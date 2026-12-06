"""AUDIT LOG and ALERTS tabs (Admin)."""

import tkinter as tk

from .theme import BG
from .widgets import cy_button


class LogTabMixin:
    """Audit log / intrusion alerts tab (Admin only)."""

    def build_log(self, nb, title, severity):
        f = self.tab(nb, title)
        wrap, tree = self.make_tree(f, [("t", "TIME"), ("u", "USER"), ("a", "ACTION"), ("d", "DETAILS"),
                                        ("s", "LEVEL")], [150, 120, 190, 380, 70])
        wrap.pack(fill="both", expand=True, padx=6, pady=10)

        def refresh():
            tree.delete(*tree.get_children())
            for r in self.core.get_log(severity):
                tag = {"ALERT": "alert", "WARN": "warn"}.get(r["severity"], "")
                tree.insert("", "end", tags=(tag,) if tag else (),
                            values=(r["ts"], r["username"], r["action"], r["details"], r["severity"]))
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(0, 10))
        cy_button(bar, "REFRESH", refresh).pack(side="left")
        refresh()
