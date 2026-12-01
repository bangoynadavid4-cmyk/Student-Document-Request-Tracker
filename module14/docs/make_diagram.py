import sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

fig, ax = plt.subplots(figsize=(14, 6.6), dpi=170)
ax.set_xlim(0, 14); ax.set_ylim(0, 6.6); ax.axis('off')
INK, MUTE = '#1f2937', '#6b7280'

def box(x, y, w, h, title, sub='', fc='#eef2ff', ec='#4338ca'):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.02,rounding_size=0.08', fc=fc, ec=ec, lw=1.4))
    ax.text(x + w/2, y + h - 0.2, title, ha='center', va='top', fontsize=9.5, weight='bold', color=INK)
    if sub: ax.text(x + w/2, y + h - 0.52, sub, ha='center', va='top', fontsize=7.6, color=MUTE, linespacing=1.35)

def arrow(x1, y1, x2, y2, c=INK, ls='-', lw=1.6):
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle='-|>', color=c, lw=lw, ls=ls))

def label(x, y, t, c=INK, ha='center', size=7.4, weight='normal'):
    ax.text(x, y, t, ha=ha, va='center', fontsize=size, color=c, linespacing=1.3, weight=weight,
            bbox=dict(fc='white', ec='none', pad=1.2, alpha=0.9))

ax.add_patch(Rectangle((0.15, 0.55), 6.3, 5.45, fc='#f9fafb', ec='#9ca3af', ls='--', lw=1.2))
ax.add_patch(Rectangle((8.05, 0.55), 5.8, 5.45, fc='#f9fafb', ec='#9ca3af', ls='--', lw=1.2))
ax.text(0.3, 5.85, 'TRUST ZONE A  -  Student Document Request Tracker (sender)', fontsize=8.6, weight='bold', color=MUTE, va='top')
ax.text(8.2, 5.85, 'TRUST ZONE B  -  Records Archive (receiver)', fontsize=8.6, weight='bold', color=MUTE, va='top')

box(0.4, 4.0, 2.2, 1.3, 'Flutter Web UI', 'student / staff\nvalidates input first', '#ecfeff', '#0e7490')
box(3.9, 4.0, 2.3, 1.3, 'Tracker API + SQLite', 'server.py (loopback HTTP)\nPBKDF2 passwords, sessions', '#ecfeff', '#0e7490')
box(3.9, 2.1, 2.3, 1.4, 'Sender', 'minimize + HMAC pseudonym\nAES-256-GCM (header = AAD)', '#eef2ff', '#4338ca')
box(0.4, 0.8, 2.6, 1.2, 'Key + token store', 'environment / secret store\n(never in repo or Flutter build)', '#fef3c7', '#b45309')

box(8.3, 3.2, 2.5, 2.1, 'Receiver (TLS server)', '1 size limit   2 bearer token\n3 header + freshness 120 s\n4 AES-GCM verify + decrypt\n5 schema   6 single-use msg id', '#eef2ff', '#4338ca')
box(11.4, 4.1, 2.25, 1.2, 'Archive DB', 'minimized record only\n(no name, no payment ref)', '#ecfdf5', '#047857')
box(11.4, 2.3, 2.25, 1.2, 'Audit log (JSONL)', 'outcome + correlation id\nno keys / tokens / payload', '#ecfdf5', '#047857')
box(8.3, 0.8, 2.5, 1.2, 'Key + token store', 'same keyring (kid), rotated\nby overlap then retire', '#fef3c7', '#b45309')

arrow(2.6, 4.65, 3.9, 4.65, '#0e7490'); label(3.25, 4.98, 'HTTP + bearer', '#0e7490')
arrow(5.05, 4.0, 5.05, 3.5, '#0e7490'); label(5.95, 3.75, 'Released rows', '#0e7490')
ax.annotate('', xy=(8.3, 2.8), xytext=(6.2, 2.8), arrowprops=dict(arrowstyle='-|>', color='#b91c1c', lw=3))
label(7.25, 3.45, 'HTTPS  TLS >= 1.2\ncertificate + hostname\nverified', '#b91c1c', weight='bold')
label(7.25, 2.15, 'envelope = header (AAD)\n+ nonce + ciphertext', '#b91c1c')
arrow(10.8, 4.6, 11.4, 4.6, '#047857'); label(11.1, 4.85, 'store', '#047857')
arrow(10.8, 3.5, 11.4, 3.0, '#047857'); label(11.1, 3.05, 'audit', '#047857')
arrow(2.0, 2.0, 3.9, 2.55, '#b45309', '--'); label(2.7, 2.45, 'load keys', '#b45309')
arrow(9.55, 2.0, 9.55, 3.2, '#b45309', '--'); label(10.15, 2.6, 'load keys', '#b45309')
ax.text(7.0, 0.2, 'Sensitive data crosses the boundary only as ciphertext. Cleartext but authenticated: version, algorithm, key id, message id, timestamp, sender. '
        'Every failure returns a safe error code and one audit line.', ha='center', fontsize=7.3, color=INK)
plt.savefig(sys.argv[1] if len(sys.argv) > 1 else 'm14_data_flow.png', bbox_inches='tight', facecolor='white')
