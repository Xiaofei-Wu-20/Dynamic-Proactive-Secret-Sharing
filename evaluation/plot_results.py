#!/usr/bin/env python3
"""
Figures of the experimental evaluation, generated from the benchmark CSV
files in evaluation/results.

Usage:
    python3 evaluation/plot_results.py

Output (in evaluation/figures):
    fig1_phases_vs_n.pdf        per-secret time of the four DPSS algorithms
    fig2_handoff_breakdown.pdf  DPSS.Handoff split into Algorithms 2, 3 and 4
    fig3_residue_class.pdf      DPSS.Handoff for m = 1..8, three committee changes
    table_micro.pdf             microbenchmarks of the primitives
"""

import os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
from matplotlib.ticker import ScalarFormatter, FuncFormatter

# ----------------------------------------------------------------
# Academic-paper style: low saturation, serif font, clean layout
# ----------------------------------------------------------------
plt.rcParams.update({
    # Font
    'font.size': 11,
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'CMU Serif', 'DejaVu Serif', 'serif'],
    'mathtext.fontset': 'cm',

    # Axes
    'axes.labelsize': 13,
    'axes.titlesize': 14,
    'axes.labelpad': 6,
    'axes.linewidth': 0.8,
    'axes.edgecolor': '#4a4a4a',
    'axes.labelcolor': '#1a1a1a',

    # Ticks
    'xtick.labelsize': 11,
    'ytick.labelsize': 11,
    'xtick.direction': 'in',
    'ytick.direction': 'in',
    'xtick.major.width': 0.8,
    'ytick.major.width': 0.8,
    'xtick.minor.width': 0.5,
    'ytick.minor.width': 0.5,
    'xtick.major.size': 4,
    'ytick.major.size': 4,
    'xtick.minor.size': 2.5,
    'ytick.minor.size': 2.5,
    'xtick.major.pad': 4,
    'ytick.major.pad': 4,
    'xtick.color': '#333333',
    'ytick.color': '#333333',

    # Legend
    'legend.fontsize': 12,
    'legend.frameon': True,
    'legend.framealpha': 0.92,
    'legend.edgecolor': '#cccccc',
    'legend.fancybox': False,
    'legend.borderpad': 0.5,
    'legend.handlelength': 1.4,

    # Grid
    'axes.grid': True,
    'grid.alpha': 0.3,
    'grid.linestyle': '-',
    'grid.linewidth': 0.5,
    'grid.color': '#b0b0b0',

    # Lines
    'lines.linewidth': 1.8,
    'lines.markersize': 6,
    'lines.markeredgewidth': 0.8,
    'lines.markeredgecolor': 'white',

    # Figure
    'figure.figsize': (5.5, 3.8),
    'figure.dpi': 150,
    'figure.facecolor': 'white',

    # Save
    'savefig.dpi': 600,
    'savefig.bbox': 'tight',
    'savefig.pad_inches': 0.05,
    'savefig.facecolor': 'white',
    'savefig.transparent': False,
})

# Line styles of the four DPSS algorithms, shared by Figures 1 and 2
PHASE_LINE = {
    'setup':       {'color': '#D4896A', 'marker': 'D', 'linestyle': '-'},
    'share':       {'color': '#5B8EC4', 'marker': 'o', 'linestyle': '-.'},
    'handoff':     {'color': '#333333', 'marker': 's', 'linestyle': '--'},
    'reconstruct': {'color': '#5BAD72', 'marker': '^', 'linestyle': ':'},
}

# Bar colours of Figure 3
BAR_COLORS = {
    'Same':     '#C1D8E9',
    'Sliding':  '#92B1D9',
    'Disjoint': '#F6C8B6',
}
BAR_EDGE = {
    'Same':     '#8AAEC8',
    'Sliding':  '#6A90BB',
    'Disjoint': '#D9967A',
}

# Input and output directories, next to this script
_HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(_HERE, 'results')
FIGURES_DIR = os.path.join(_HERE, 'figures')


def ensure_dirs():
    os.makedirs(FIGURES_DIR, exist_ok=True)


def load_csv(name):
    path = os.path.join(RESULTS_DIR, name)
    if not os.path.exists(path):
        print(f"  [SKIP] {path} not found")
        return None
    df = pd.read_csv(path)
    print(f"  [OK] Loaded {path} ({len(df)} rows)")
    return df


def save_fig(fig, basename):
    path = os.path.join(FIGURES_DIR, f'{basename}.pdf')
    fig.savefig(path)
    print(f"  -> Saved {path}")


def set_pow2_log_yticks(ax, y_top_exp, y_bot_exp, step=2):
    """Log2 y-axis with ticks 2^k for k in range(y_bot_exp, y_top_exp+1, step)."""
    ticks = [2.0**k for k in range(y_bot_exp, y_top_exp + 1, step)]

    def _fmt(val, pos):
        if val <= 0:
            return ''
        exp = round(np.log2(val))
        if exp == 0:
            return '$1$'
        else:
            return f'$2^{{{exp}}}$'

    ax.set_yscale('log', base=2)
    ax.set_yticks(ticks)
    ax.yaxis.set_major_formatter(FuncFormatter(_fmt))
    ax.yaxis.set_minor_locator(mticker.NullLocator())
    return ticks


# ================================================================
# Figure 1: per-secret time of the four DPSS algorithms vs committee size n
# (DPSS.Setup is a one-time total)
# ================================================================
def plot_fig1(df):
    fig, ax = plt.subplots(figsize=(5.8, 4.2))

    phases = [
        ('setup_ms',                  'DPSS.Setup (total)',       'setup'),
        ('share_per_secret_ms',       'DPSS.Share',               'share'),
        ('handoff_per_secret_ms',     'DPSS.Handoff (amort.)',    'handoff'),
        ('reconstruct_per_secret_ms', 'DPSS.Reconstruct',         'reconstruct'),
    ]

    for col, label, phase_key in phases:
        if col not in df.columns:
            continue
        vals = df[col] / 1000.0   # ms -> s
        sty = PHASE_LINE[phase_key]
        ax.plot(df['n'], vals,
                color=sty['color'],
                marker=sty['marker'],
                linestyle=sty['linestyle'],
                markerfacecolor=sty['color'],
                markeredgecolor='white',
                markeredgewidth=0.8,
                linewidth=1.8,
                markersize=6,
                label=label,
                zorder=3)

    # One tick per committee size
    ax.set_xscale('linear')
    ax.set_xticks(df['n'].values)
    ax.get_xaxis().set_major_formatter(ScalarFormatter())
    ax.tick_params(axis='x', which='minor', bottom=False)

    set_pow2_log_yticks(ax, y_top_exp=4, y_bot_exp=-16, step=4)
    ax.set_ylim(2**-17.5, 2**5.5)

    ax.set_xlabel('Committee size $n$')
    ax.set_ylabel('Running time (s)')

    ax.legend(loc='upper left', borderaxespad=0.8,
              bbox_to_anchor=(0.0, 1.0), ncol=2)

    ax.grid(which='minor', alpha=0.0)
    ax.grid(which='major', alpha=0.3)

    fig.tight_layout()
    save_fig(fig, 'fig1_phases_vs_n')
    plt.close(fig)


# ================================================================
# Figure 2: DPSS.Handoff split into Algorithms 2, 3 and 4 vs n
# ================================================================
def plot_fig2(df):
    """Per-secret wall-clock time of the three Handoff windows.

    The windows do not overlap, so in every sample they add up to the
    Handoff total minus the bookkeeping reported as other_per_secret_ms.
    The plotted values are per-column medians and need not add up exactly.
    """
    fig, ax = plt.subplots(figsize=(5.8, 4.2))

    n_vals = df['n'].values
    cs    = df['coupled_sharing_per_secret_ms'].values / 1000.0   # ms -> s
    bg    = df['batch_gen_per_secret_ms'].values / 1000.0
    ref   = df['refresh_per_secret_ms'].values / 1000.0
    total = df['handoff_per_secret_ms'].values / 1000.0

    c_cs  = '#C49A30'
    c_bg  = '#6888A0'
    c_ref = '#9B5B8C'

    ax.plot(n_vals, cs, color=c_cs, linewidth=1.6,
            linestyle='-.', marker='o', markersize=5,
            markeredgecolor='white', markeredgewidth=0.6,
            label='Alg 2: Verifiable Coupled Sharing (amort.)', zorder=3)
    ax.plot(n_vals, bg, color=c_bg, linewidth=1.6,
            linestyle='-.', marker='^', markersize=5,
            markeredgecolor='white', markeredgewidth=0.6,
            label='Alg 3: Batch Generation (amort.)', zorder=3)
    ax.plot(n_vals, ref, color=c_ref, linewidth=1.6,
            linestyle=':', marker='D', markersize=5,
            markeredgecolor='white', markeredgewidth=0.6,
            label='Alg 4: Refresh (amort.)', zorder=3)

    # Handoff total, in the style of Figure 1
    ho_sty = PHASE_LINE['handoff']
    ax.plot(n_vals, total,
            color=ho_sty['color'], linewidth=1.8,
            linestyle=ho_sty['linestyle'], marker=ho_sty['marker'],
            markersize=6, markerfacecolor=ho_sty['color'],
            markeredgecolor='white', markeredgewidth=0.6,
            label='DPSS.Handoff (amort.)', zorder=4)

    ax.set_xlabel('Committee size $n$')
    ax.set_ylabel('Running time (s)')
    ax.set_xticks(n_vals)
    ax.get_xaxis().set_major_formatter(ScalarFormatter())

    set_pow2_log_yticks(ax, y_top_exp=0, y_bot_exp=-12, step=2)
    ax.set_ylim(2**-12.5, 2**0.5)

    ax.legend(loc='lower right', fontsize=12, borderaxespad=0.6, handlelength=2.0)
    ax.grid(which='major', alpha=0.3)
    ax.grid(which='minor', alpha=0.0)

    fig.tight_layout()
    save_fig(fig, 'fig2_handoff_breakdown')
    plt.close(fig)


# ================================================================
# Figure 3: per-secret DPSS.Handoff time for m = 1..8 secrets and the
# committee changes Same / Sliding / Disjoint
# ================================================================

def _add_pct_annotations(ax, x, same_vals, disjoint_vals, width, fontsize=7):
    """Annotate every Disjoint bar with its increase over the Same bar."""
    for i in range(len(x)):
        s_val = same_vals[i]
        d_val = disjoint_vals[i]
        if s_val > 0:
            pct = (d_val - s_val) / s_val * 100.0
            if pct < 10:
                txt = f'+{pct:.1f}%'
            else:
                txt = f'+{pct:.0f}%'
            ax.text(x[i] + width, d_val * 1.08, txt,
                    ha='center', va='bottom', fontsize=fontsize,
                    color='#B8704E', fontweight='bold',
                    bbox=dict(boxstyle='round,pad=0.1', facecolor='white',
                              edgecolor='none', alpha=0.7),
                    zorder=6, clip_on=False)


def plot_fig3(df):
    fig, ax = plt.subplots(figsize=(5.8, 4.2))

    m_vals = df['m'].values
    x = np.arange(len(m_vals))
    width = 0.25

    same_vals = df['same_per_secret_ms'].values / 1000.0
    disjoint_vals = df['disjoint_per_secret_ms'].values / 1000.0

    ax.bar(x - width,
           same_vals,
           width,
           label=r"$\mathit{Same}$ ($\mathcal{P} = \mathcal{P}'$)",
           color=BAR_COLORS['Same'],
           edgecolor=BAR_EDGE['Same'],
           linewidth=0.7,
           zorder=3)
    ax.bar(x,
           df['sliding_per_secret_ms'].values / 1000.0,
           width,
           label=r"$\mathit{Sliding}$ ($|\mathcal{P} \cap \mathcal{P}'| = \lceil n/2 \rceil$)",
           color=BAR_COLORS['Sliding'],
           edgecolor=BAR_EDGE['Sliding'],
           linewidth=0.7,
           zorder=3)
    ax.bar(x + width,
           disjoint_vals,
           width,
           label=r"$\mathit{Disjoint}$ ($\mathcal{P} \cap \mathcal{P}' = \emptyset$)",
           color=BAR_COLORS['Disjoint'],
           edgecolor=BAR_EDGE['Disjoint'],
           linewidth=0.7,
           zorder=3)

    _add_pct_annotations(ax, x, same_vals, disjoint_vals, width, fontsize=7)

    ax.set_xlabel('Number of secrets $m$')
    ax.set_ylabel('Running time (s)')
    ax.set_xticks(x)
    ax.set_xticklabels([str(m) for m in m_vals])

    set_pow2_log_yticks(ax, y_top_exp=0, y_bot_exp=-4, step=2)
    ax.set_ylim(2**-4.8, 2**0.5)

    ax.legend(loc='upper right', borderaxespad=0.8, fontsize=12)
    ax.grid(which='major', alpha=0.3, axis='y')
    ax.grid(which='major', alpha=0.0, axis='x')

    fig.tight_layout()
    save_fig(fig, 'fig3_residue_class')
    plt.close(fig)


# ================================================================
# Table of the microbenchmarks
# ================================================================

# Display names of the operations
_OP_DISPLAY = {
    'G1 ScalarMul':   r'$\mathsf{G_1\;ScalarMul}$',
    'G2 ScalarMul':   r'$\mathsf{G_2\;ScalarMul}$',
    'Pairing':        r'$\mathsf{Pairing}$',
    'KZG_Commit':     r'$\mathsf{Commit}$',
    'KZG_ProveDeg':   r'$\mathsf{ProveDeg}$',
    'KZG_Eval':       r'$\mathsf{Eval}$',
    'KZG_VerifyEval': r'$\mathsf{VerifyEval}$',
    'KZG_VerifyDeg':  r'$\mathsf{VerifyDeg}$',
    'BLS_Sign':       r'$\mathsf{Sign}$',
    'BLS_Verify':     r'$\mathsf{Verify}$',
    'BLS_GenPoP':     r'$\mathsf{GenPoP}$',
    'BLS_VerifyPoP':  r'$\mathsf{VerifyPoP}$',
    'BLS_VerifyAgg':  r'$\mathsf{VerifyAgg}$',
    'Hash-to-G1':     r'$\mathsf{Hash\text{-}to\text{-}G_1}$',
    'LagrangeInterp':     r'$\mathsf{LagrangeInterp}$',
    'LagrangeEvalZero':   r'$\mathsf{LagrangeEvalZero}$',
}

# Only this row of BLS_VerifyAgg is shown
_VERIFYAGG_REPR_PARAM = 'k=7'


def _preprocess_micro(df):
    """Select the rows of the table and add the display names."""
    mask_agg = df['operation'] == 'BLS_VerifyAgg'
    mask_repr = df['parameter'] == _VERIFYAGG_REPR_PARAM
    df_filtered = df[~mask_agg | (mask_agg & mask_repr)].copy()

    df_filtered['display_op'] = df_filtered['operation'].map(
        lambda op: _OP_DISPLAY.get(op, op)
    )
    return df_filtered.reset_index(drop=True)


def plot_micro_table(df):
    df = _preprocess_micro(df)

    # LaTeX source of the table
    print("\n  LaTeX table:")
    print("  \\begin{tabular}{llr}")
    print("  \\toprule")
    print("  Operation & Parameter & Median ($\\mu$s) \\\\")
    print("  \\midrule")
    for _, row in df.iterrows():
        param = row['parameter'] if row['parameter'] != '-' else '--'
        print(f"  {row['display_op']} & {param} & {row['median_us']:.1f} \\\\")
    print("  \\bottomrule")
    print("  \\end{tabular}")

    # The same table as a figure
    n_rows = len(df)
    fig_height = max(3.5, 0.32 * n_rows + 1.0)
    fig, ax = plt.subplots(figsize=(6.2, fig_height))
    ax.axis('off')

    cell_text = []
    for _, row in df.iterrows():
        param = str(row['parameter']) if str(row['parameter']) != '-' else '\u2014'
        val = row['median_us']
        if val >= 1000:
            val_str = f"{val:,.1f}"
        else:
            val_str = f"{val:.2f}"
        cell_text.append([row['display_op'], param, val_str])

    table = ax.table(
        cellText=cell_text,
        colLabels=['Operation', 'Parameter', 'Median (\u03bcs)'],
        cellLoc='center',
        loc='center',
        colWidths=[0.38, 0.22, 0.22],
    )
    table.auto_set_font_size(False)
    table.set_fontsize(9)
    table.scale(1.0, 1.35)

    header_color = '#92B1D9'
    for j in range(3):
        cell = table[0, j]
        cell.set_facecolor(header_color)
        cell.set_text_props(color='white', fontweight='bold', fontsize=9.5)
        cell.set_edgecolor('#6A90BB')
        cell.set_linewidth(0.6)

    # Alternating row colours
    row_colors = ['#EEF4FA', '#ffffff']
    for i in range(1, n_rows + 1):
        bg = row_colors[i % 2]
        for j in range(3):
            cell = table[i, j]
            cell.set_facecolor(bg)
            cell.set_edgecolor('#d0d0d0')
            cell.set_linewidth(0.4)

    fig.tight_layout()
    save_fig(fig, 'table_micro')
    plt.close(fig)


def main():
    ensure_dirs()

    df_n = load_csv('scalability_n.csv')
    if df_n is not None:
        plot_fig1(df_n)
        plot_fig2(df_n)

    df_res = load_csv('residue_class.csv')
    if df_res is not None:
        plot_fig3(df_res)

    df_micro = load_csv('micro.csv')
    if df_micro is not None:
        plot_micro_table(df_micro)

    print(f"Figures written to {FIGURES_DIR}")


if __name__ == '__main__':
    main()
