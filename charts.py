"""Два графика для отчёта. Рендеринг без графического интерфейса."""
from collections import Counter

from matplotlib.figure import Figure


def bar_chart(path, title, caption, items, colors):
    fig = Figure(figsize=(8, 3.8), dpi=150)
    fig.text(0.055, 0.85, title, fontsize=18, weight="bold", color="#162641")
    fig.text(0.055, 0.76, caption, fontsize=11, color="#516178")
    ax = fig.add_axes([0.25, 0.08, 0.68, 0.61])
    ax.set_axis_off()
    if not items:
        fig.text(0.055, 0.45, "Нет данных для графика", color="#516178", fontsize=12)
    else:
        labels, counts = zip(*items)
        ax.barh(labels, counts, height=0.56, color=colors)
        ax.invert_yaxis()
        ax.set_xlim(0, 1.12 * max(counts))
        for i, (label, count) in enumerate(items):
            ax.annotate(label, (0, i), (-12, 0), textcoords="offset points",
                        ha="right", va="center", color="#293951", fontsize=11)
            ax.annotate(str(count), (count, i), (8, 0), textcoords="offset points",
                        va="center", weight="bold", color="#162641", fontsize=12)
    fig.savefig(path)


def save_charts(events, rows, levels, output):
    counts = events["src_ip"].value_counts()
    bar_chart(output / "top_ips.png", "Срабатывания Suricata по IP",
              f"Первые пять адресов  ·  Всего срабатываний за период — {len(events)}",
              list(counts.head(5).items()), "#3063C9")

    risks = Counter(row["risk_level"] for row in rows)
    bar_chart(output / "risk_levels.png", "Распределение угроз по уровню риска",
              f"Всего записей в отчёте — {len(rows)}",
              [(level, risks[level]) for level in reversed(levels)] if rows else [],
              ["#C63250", "#D96724", "#D8A21E", "#258672"])
