"""Учебный мониторинг по журналу Suricata, оценкам Vulners и FIRST."""
import argparse
import json
import logging
import re
from bisect import bisect_right
from ipaddress import ip_address
from pathlib import Path

import pandas as pd
import requests

from charts import save_charts

ROOT = Path(__file__).resolve().parent
LEVELS = ("Низкий", "Средний", "Высокий", "Критический")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
VULNERS = "https://vulners.com/api/v4/search/references"
FIRST = "https://api.first.org/data/v1/epss"


def read_alerts(path):
    events = []
    try:
        # Читаем по строкам в байтах, чтобы ошибка кодировки не испортила весь файл.
        with open(path, "rb") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    event = json.loads(line)
                    if event["event_type"] != "alert":
                        continue
                    ip = str(ip_address(event["src_ip"]))
                    tags = event["alert"].get("metadata", {}).get("cve", [])
                    if isinstance(tags, str):
                        tags = [tags]
                    ids = {tag.upper().replace("_", "-") for tag in tags}
                    events.append((ip, sorted(filter(CVE.fullmatch, ids))))
                except (ValueError, KeyError, TypeError, AttributeError):
                    logging.warning("Suricata: пропущена повреждённая строка %d", number)
    except OSError as error:
        logging.warning("Не удалось прочитать журнал: %s", error)
    logging.info("Срабатываний Suricata: %d", len(events))
    return pd.DataFrame(events, columns=["src_ip", "cve"])


def request_json(service, method, url, timeout, **kwargs):
    try:
        response = requests.request(method, url, timeout=timeout, allow_redirects=False, **kwargs)
        if response.status_code == 429:
            logging.warning("%s: превышен лимит запросов (429)", service)
            return {}
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict) or body.get("result") == "error":
            raise ValueError
        return body
    except requests.Timeout:
        logging.warning("%s: истекло время ожидания", service)
    except requests.RequestException as error:
        # Текст исключения может содержать URL с токеном Telegram.
        detail = error.response.status_code if error.response is not None else type(error).__name__
        logging.warning("%s: запрос не выполнен (%s), продолжаю с доступными данными", service, detail)
    except ValueError:
        logging.warning("%s: некорректный ответ", service)
    return {}


def get_scores(ids, cfg, offline):
    try:
        snapshot = json.loads((ROOT / cfg["snapshot"]).read_text(encoding="utf-8"))
        cached_cvss = snapshot["vulners"]
        cached_epss = snapshot["first"]
        if not isinstance(cached_cvss, dict) or not isinstance(cached_epss, list):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        logging.warning("Не удалось прочитать локальные оценки")
        cached_cvss, cached_epss = {}, []

    if not ids:
        ids = sorted(key for key in cached_cvss if CVE.fullmatch(key))
    scores = {key: {"cvss": None, "epss": None} for key in ids}

    def add_cvss(key, doc, source):
        try:
            value = float(doc["cvss"]["score"])
            if doc["id"] != "NVD:" + key or not 0 <= value <= 10:
                raise ValueError
            scores[key].update(cvss=value, cvss_source=source)
        except (KeyError, TypeError, ValueError):
            logging.warning("%s: нет корректной оценки CVSS для %s", source, key)

    def add_epss(records, source):
        if not isinstance(records, list):
            return
        for item in records:
            try:
                key = item["cve"]
                if key not in scores or (cfg["epss_date"] and item["date"] != cfg["epss_date"]):
                    continue
                value = float(item["epss"])
                if not 0 <= value <= 1:
                    raise ValueError
                scores[key].update(epss=value, epss_date=item["date"], epss_source=source)
            except (KeyError, TypeError, ValueError):
                logging.warning("%s: пропущена некорректная запись EPSS", source)

    for key in ids:
        if key in cached_cvss:
            add_cvss(key, cached_cvss[key], "Vulners (снимок)")
    add_epss(cached_epss, "FIRST (снимок)")
    if not offline:
        token = cfg["vulners_api_key"]
        for key in ids:
            body = request_json(
                "Vulners", "GET", VULNERS, cfg["timeout"],
                headers={"X-Api-Key": token} if token else {},
                params={"id": key, "type": "nvd", "size": 1,
                        "fields": json.dumps(["id", "cvss"], separators=(",", ":"))},
            )
            if not body:
                break  # При сбое или лимите не повторяем запрос для каждого CVE.
            try:
                doc = body["result"]["references"]["nvd"][0]
                add_cvss(key, doc, "Vulners API")
            except (KeyError, IndexError, TypeError):
                logging.warning("Vulners: нет записи NVD для %s", key)

        for i in range(0, len(ids), 50):
            batch = ids[i:i + 50]
            body = request_json(
                "FIRST", "GET", FIRST, cfg["timeout"],
                params={"cve": ",".join(batch), "date": cfg["epss_date"] or None},
            )
            if not body:
                break
            add_epss(body.get("data"), "FIRST API")

    for key, values in scores.items():
        logging.info("%s: %s, %s", key, values.get("cvss_source", "нет CVSS"),
                     values.get("epss_source", "нет EPSS"))
    return scores


def risk(count, cvss, epss, thresholds):
    score = 4 * (cvss or 0) + min(5 * count, 50) + min(100 * (epss or 0), 10)
    score = round(score, 1)
    return score, LEVELS[bisect_right(thresholds, score)]


def analyze(events, scores, thresholds):
    if events.empty:
        groups = [((None, key), 0) for key in scores]
    else:
        pairs = events.explode("cve").fillna("")
        groups = pairs.groupby(["src_ip", "cve"]).size().items()

    results = []
    for (ip, key), count in groups:
        metrics = scores.get(key, {"cvss": None, "epss": None})
        if not ip and metrics["cvss"] is None and metrics["epss"] is None:
            continue
        score, level = risk(count, metrics["cvss"], metrics["epss"], thresholds)
        results.append({"src_ip": ip, "cve": key or None, "alerts": int(count),
                        **metrics, "risk_score": score, "risk_level": level})
    return sorted(results, key=lambda row: row["risk_score"], reverse=True)


def respond(row, cfg, telegram):
    level = row["risk_level"]
    label = row["src_ip"] or "Без сетевых событий"
    message = f"{level} риск ({row['risk_score']}) | {label} | {row['cve'] or 'без CVE'}"
    if level == "Низкий":
        logging.info(message)
        return "Запись в журнал"
    logging.warning(message)
    if level == "Средний":
        return "Предупреждение в консоли"
    actions = []
    if level == "Критический" and row["src_ip"]:
        actions.append("Имитация блокировки IP")
        logging.warning("Имитация блокировки IP %s", label)
    if telegram:
        url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
        result = request_json("Telegram", "POST", url, cfg["timeout"],
                              json={"chat_id": cfg["telegram_chat_id"], "text": message})
        actions.append("Telegram: отправлено" if result.get("ok") else "Telegram: ошибка")
    else:
        actions.append("Имитация уведомления")
        logging.warning("Уведомление (демо): %s", message)
    return " · ".join(actions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, help="Путь к журналу Suricata EVE JSON")
    parser.add_argument("--output", type=Path, help="Каталог с результатами")
    parser.add_argument("--critical", type=float, help="Порог критического риска")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="Работать без сети")
    mode.add_argument("--telegram", action="store_true", help="Отправлять уведомления в Telegram")
    args = parser.parse_args()
    path = ROOT / "config.json"
    if not path.exists():
        path = ROOT / "config.example.json"
    cfg = json.loads(path.read_text(encoding="utf-8"))
    thresholds = cfg["thresholds"]
    if args.critical is not None:
        thresholds[2] = args.critical
    if not 0 < thresholds[0] < thresholds[1] < thresholds[2] <= 100:
        parser.error("Пороги должны возрастать и лежать в диапазоне от 1 до 100")
    if args.telegram and not (cfg["telegram_bot_token"] and cfg["telegram_chat_id"]):
        parser.error("Укажите токен и chat_id в config.json")

    output = args.output or ROOT / cfg["output"]
    output.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(output / "monitor.log", encoding="utf-8"),
                                  logging.StreamHandler()])
    events = read_alerts(args.log or ROOT / cfg["log"])
    ids = sorted({key for tags in events["cve"] for key in tags})
    scores = get_scores(ids, cfg, args.offline)
    rows = analyze(events, scores, thresholds)
    for row in rows:
        row["action"] = respond(row, cfg, args.telegram)

    report = {"alerts": len(events), "thresholds": thresholds, "threats": rows}
    (output / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                                        encoding="utf-8")
    save_charts(events, rows, LEVELS, output)
    logging.info("Записей в отчёте: %d. Результаты: %s", len(rows), output)


if __name__ == "__main__":
    main()
