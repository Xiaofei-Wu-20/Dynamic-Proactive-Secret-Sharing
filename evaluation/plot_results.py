#!/usr/bin/env python3
"""
evaluation/plot_results.py
Generate publication-quality figures from DPSS benchmark CSV data.

Usage:
    cd evaluation
    python3 plot_results.py

Outputs:
    figures/fig1_phases_vs_n.pdf
    figures/fig2_handoff_breakdown.pdf
    figures/fig3_residue_class.pdf
    figures/table_micro.pdf
"""

import os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')  # non-interactive backend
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

# ----------------------------------------------------------------
# Unified color palette for phases (consistent across all figures)
#   Setup       -> warm brown   #D4896A  (solid line)
#   Share       -> steel blue   #5B8EC4  (dash-dot line)
#   Handoff     -> dark grey    #333333  (dashed line)
#   Reconstruct -> sage green   #5BAD72  (dotted line)
# ----------------------------------------------------------------
PHASE_LINE = {
    'setup':       {'color': '#D4896A', 'marker': 'D', 'linestyle': '-'},
    'share':       {'color': '#5B8EC4', 'marker': 'o', 'linestyle': '-.'},
    'handoff':     {'color': '#333333', 'marker': 's', 'linestyle': '--'},
    'reconstruct': {'color': '#5BAD72', 'marker': '^', 'linestyle': ':'},
}

# Fig3 bar colors: low-saturation, bright, airy
BAR_COLORS = {
    'Same':     '#C1D8E9',   # light sky blue  (R193 G216 B233)
    'Sliding':  '#92B1D9',   # steel blue      (R146 G177 B217)
    'Disjoint': '#F6C8B6',   # soft peach      (R246 G200 B182)
}
BAR_EDGE = {
    'Same':     '#8AAEC8',
    'Sliding':  '#6A90BB',
    'Disjoint': '#D9967A',
}

RESULTS_DIR = 'results'
FIGURES_DIR = 'figures'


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
    """Save figure as PDF (vector) only."""
    path = os.path.join(FIGURES_DIR, f'{basename}.pdf')
    fig.savefig(path)
    print(f"  -> Saved {path}")


def set_pow2_log_yticks(ax, y_top_exp, y_bot_exp, step=2):
    """
    Set y-axis to log2 scale with ticks at 2^k for k in
    range(y_bot_exp, y_top_exp+1, step).
    Labels formatted as 2^k (LaTeX math).
    step=2 means every other power of 2 (i.e. 2^0, 2^-2, 2^-4 ...).
    """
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
# Figure 1: DPSS per-secret protocol phases vs committee size n
#
# New CSV columns (per-secret amortized, m=(n+1)/2 per config):
#   n,t,m,slots_per_batch,batch_rounds,
#   setup_ms,share_per_secret_ms,handoff_per_secret_ms,
#   reconstruct_per_secret_ms,...
#
# Requirements:
#   - Log2 y-axis with 2^k ticks (step=2): 2^2, 2^0, 2^-2, 2^-4, ...
#   - y_top = 2^2 = 4 s  (Handoff max ~1.43 s fits well)
#   - y_bot chosen to include Reconstruct (~0.0004 s ≈ 2^-11.3)
#   - Legend must not overlap any curve
#   - Same phase colors as Fig2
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

    # X-axis: linear with all n values shown
    ax.set_xscale('linear')
    ax.set_xticks(df['n'].values)
    ax.get_xaxis().set_major_formatter(ScalarFormatter())
    ax.tick_params(axis='x', which='minor', bottom=False)

    # Y-axis: log2 scale, ticks at 2^k (step=4)
    # Data ranges (seconds):
    #   Handoff:     0.072 ~ 1.433  (2^-3.8 ~ 2^0.52)
    #   Share:       0.023 ~ 0.414  (2^-5.4 ~ 2^-1.3)
    #   Reconstruct: 0.000012 ~ 0.000372  (2^-16.3 ~ 2^-11.4)
    # Ticks at step=4: 2^4=16, 2^0=1, 2^-4=0.0625, 2^-8=0.0039, 2^-12=0.000244, 2^-16=0.0000153
    # → all three curves land in distinct bands, well spread across the plot
    set_pow2_log_yticks(ax, y_top_exp=4, y_bot_exp=-16, step=4)
    ax.set_ylim(2**-17.5, 2**5.5)

    ax.set_xlabel('Committee size $n$')
    ax.set_ylabel('Running time (s)')

    # Legend: placed outside plot area at top to avoid overlapping curves
    ax.legend(loc='upper left', borderaxespad=0.8,
              bbox_to_anchor=(0.0, 1.0), ncol=2)

    ax.grid(which='minor', alpha=0.0)
    ax.grid(which='major', alpha=0.3)

    fig.tight_layout()
    save_fig(fig, 'fig1_phases_vs_n')
    plt.close(fig)


# ================================================================
# Figure 2: DPSS.Handoff internal breakdown vs n
# Line chart showing Coupled Sharing / Batch Gen / Refresh sub-phases
# ================================================================
def plot_fig2(df):
    """Handoff internal breakdown: CS / BG / Refresh per-secret vs n.

    Line chart — each sub-phase plotted independently (NOT stacked),
    because sub-phase timings are wall-clock measurements that overlap
    due to parallelism, so their sum exceeds the actual Handoff
    wall-clock.  A stacked area would falsely imply additivity.
    """
    fig, ax = plt.subplots(figsize=(5.8, 4.2))

    _plot_handoff_breakdown_on_ax(ax, df)

    fig.tight_layout()
    save_fig(fig, 'fig2_handoff_breakdown')
    plt.close(fig)


def _plot_handoff_breakdown_on_ax(ax, df, title=None, legend_fontsize=12):
    """Draw Handoff sub-phase line chart on a given Axes.

    Data semantics:
      - CS (amort.) = coupled_sharing_wallclock / m   — one batch produces
            n-t slots; wall-clock amortized over m secrets.
      - BG (amort.) = batch_gen_wallclock / m         — same amortization.
      - Refresh     = Σ wc_ref[ell] / m ≈ single-secret refresh wall-clock.
            m refreshes run in parallel; this is the *actual per-secret*
            cost (not amortized).
      - DPSS.Handoff (amort.) = Handoff_wallclock / m (same as fig1).
            Note: CS + BG + Refresh > Handoff because the m parallel
            refreshes finish in wall-clock ≈ max(single) ≈ Refresh,
            but Handoff/m divides that by m.  The gap illustrates the
            parallelism benefit; explained in the paper text.
    """
    n_vals = df['n'].values
    cs    = df['coupled_sharing_per_secret_ms'].values / 1000.0   # s
    bg    = df['batch_gen_per_secret_ms'].values / 1000.0
    ref   = df['refresh_per_secret_ms'].values / 1000.0           # ≈ single refresh
    total = df['handoff_per_secret_ms'].values / 1000.0

    # --- Sub-phase styles: muted colours, non-solid lines ---
    # Distinct from PHASE_LINE palette to avoid confusion with phase-level curves
    c_cs  = '#C49A30'   # amber / dark gold
    c_bg  = '#6888A0'   # slate blue
    c_ref = '#9B5B8C'   # muted plum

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
            label='Alg 4: Refresh', zorder=3)

    # DPSS.Handoff total — identical style to fig1 (from PHASE_LINE)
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

    # Log2 y-axis: ref_implied ~0.002-0.024 s, CS ~0.024-0.43 s, BG ~0.0004-0.30 s
    set_pow2_log_yticks(ax, y_top_exp=0, y_bot_exp=-12, step=2)
    ax.set_ylim(2**-12.5, 2**0.5)

    ax.legend(loc='lower right', fontsize=legend_fontsize, borderaxespad=0.6, handlelength=2.0)
    ax.grid(which='major', alpha=0.3)
    ax.grid(which='minor', alpha=0.0)

    if title:
        ax.set_title(title, fontsize=10, pad=6)


# ================================================================
# Figure 3: DPSS.Handoff cost by residue class (m mod 8)
# Grouped bar chart: 3 bars (Same/Sliding/Disjoint) per m value
#
# Requirements:
#   - Low saturation, bright, airy, NOT dull/heavy
#   - Use reference palette: sky blue / steel blue / soft peach
#   - Legend labels: "Committee Same", "Committee Sliding", "Committee Disjoint"
# ================================================================

def _add_pct_annotations(ax, x, same_vals, disjoint_vals, width, fontsize=7):
    """Add percentage increase annotations (Disjoint vs Same) above Disjoint bars."""
    for i in range(len(x)):
        s_val = same_vals[i]
        d_val = disjoint_vals[i]
        if s_val > 0:
            pct = (d_val - s_val) / s_val * 100.0
            if pct < 10:
                txt = f'+{pct:.1f}%'
            else:
                txt = f'+{pct:.0f}%'
            # Position above the Disjoint bar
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

    # Per-secret DPSS.Handoff time by committee overlap mode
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
           label=r"$\mathit{Sliding}$ ($|\mathcal{P} \cap \mathcal{P}'| = \lfloor n/2 \rfloor$)",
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

    # Add percentage increase annotations (Disjoint vs Same)
    _add_pct_annotations(ax, x, same_vals, disjoint_vals, width, fontsize=7)

    ax.set_xlabel('Number of secrets $m$')
    ax.set_ylabel('Running time (s)')
    ax.set_xticks(x)
    ax.set_xticklabels([str(m) for m in m_vals])

    # Y-axis: log2 scale with 2^k ticks (step=2), same style as Fig1 & Fig2
    # Data range (per-secret, seconds):
    #   same:     0.168 ~ 1.175  (2^-2.57 ~ 2^0.23)
    #   sliding:  0.194 ~ 1.358  (2^-2.37 ~ 2^0.44)
    #   disjoint: 0.225 ~ 1.548  (2^-2.15 ~ 2^0.63)
    # Data: min ~0.063s ≈ 2^-4, max ~0.56s ≈ 2^-0.8
    # Ticks at step=2: 2^-4=0.0625, 2^-2=0.25, 2^0=1
    set_pow2_log_yticks(ax, y_top_exp=0, y_bot_exp=-4, step=2)
    ax.set_ylim(2**-4.8, 2**0.5)

    ax.legend(loc='upper right', borderaxespad=0.8, fontsize=12)
    ax.grid(which='major', alpha=0.3, axis='y')
    ax.grid(which='major', alpha=0.0, axis='x')

    fig.tight_layout()
    save_fig(fig, 'fig3_residue_class')
    plt.close(fig)


# ================================================================
# Table: Micro-benchmarks (rendered as clean academic table figure)
# ================================================================

# Display name mapping: strip KZG_/BLS_ prefixes, use $\mathsf{...}$ font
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

# For BLS_VerifyAgg, keep only the representative k=7 row
_VERIFYAGG_REPR_PARAM = 'k=7'


def _preprocess_micro(df):
    """Filter and format micro-benchmark DataFrame for table display.

    - For BLS_VerifyAgg, keep only the representative parameter row (n=7).
    - Map operation names to display names (mathsf, no prefix).
    """
    # Keep only the representative BLS_VerifyAgg row
    mask_agg = df['operation'] == 'BLS_VerifyAgg'
    mask_repr = df['parameter'] == _VERIFYAGG_REPR_PARAM
    df_filtered = df[~mask_agg | (mask_agg & mask_repr)].copy()

    # Map operation names
    df_filtered['display_op'] = df_filtered['operation'].map(
        lambda op: _OP_DISPLAY.get(op, op)
    )
    return df_filtered.reset_index(drop=True)


def plot_micro_table(df):
    df = _preprocess_micro(df)

    # Print LaTeX-formatted table to stdout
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

    # Render as a clean figure
    n_rows = len(df)
    fig_height = max(3.5, 0.32 * n_rows + 1.0)
    fig, ax = plt.subplots(figsize=(6.2, fig_height))
    ax.axis('off')

    cell_text = []
    for _, row in df.iterrows():
        param = str(row['parameter']) if str(row['parameter']) != '-' else '—'
        val = row['median_us']
        if val >= 1000:
            val_str = f"{val:,.1f}"
        else:
            val_str = f"{val:.2f}"
        cell_text.append([row['display_op'], param, val_str])

    table = ax.table(
        cellText=cell_text,
        colLabels=['Operation', 'Parameter', 'Median (μs)'],
        cellLoc='center',
        loc='center',
        colWidths=[0.38, 0.22, 0.22],
    )
    table.auto_set_font_size(False)
    table.set_fontsize(9)
    table.scale(1.0, 1.35)

    # Header: steel blue from reference palette
    header_color = '#92B1D9'
    for j in range(3):
        cell = table[0, j]
        cell.set_facecolor(header_color)
        cell.set_text_props(color='white', fontweight='bold', fontsize=9.5)
        cell.set_edgecolor('#6A90BB')
        cell.set_linewidth(0.6)

    # Alternating row colors: very light blue / white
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


# ================================================================
# Main
# ================================================================
def main():
    ensure_dirs()

    print("=" * 60)
    print("DPSS Evaluation — Generating Publication-Quality Figures")
    print("=" * 60)

    # Figure 1: Per-secret scalability w.r.t. n
    print("\n[1] Loading scalability_n.csv...")
    df_n = load_csv('scalability_n.csv')
    if df_n is not None:
        print("  Generating Fig 1 (DPSS per-secret phases vs n)...")
        plot_fig1(df_n)

    # Figure 2: Handoff internal breakdown
    if df_n is not None:
        print("\n[2] Generating Fig 2 (Handoff internal breakdown vs n)...")
        plot_fig2(df_n)

    # Figure 3: Residue class analysis
    print("\n[3] Loading residue_class.csv...")
    df_res = load_csv('residue_class.csv')
    if df_res is not None:
        print("  Generating Fig 3 (DPSS.Handoff by residue class)...")
        plot_fig3(df_res)

    # Table: Micro-benchmarks
    print("\n[4] Loading micro.csv...")
    df_micro = load_csv('micro.csv')
    if df_micro is not None:
        print("  Generating micro-benchmark table...")
        plot_micro_table(df_micro)

    print("\n" + "=" * 60)
    print("Done! Figures saved as PDF (vector).")
    print(f"Output directory: {os.path.abspath(FIGURES_DIR)}")
    print("=" * 60)


if __name__ == '__main__':
    main()
