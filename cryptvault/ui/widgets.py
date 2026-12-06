"""Reusable themed widgets: buttons, entries, message box and form dialog."""

import tkinter as tk
from tkinter import ttk

from ..validation import generate_password
from .theme import BG, CYAN, DIM, DRED, FONT, FONT_B, PANEL, PINK, RED, TXT


def center(win, parent=None):
    win.update_idletasks()
    w, h = win.winfo_width(), win.winfo_height()
    if parent is not None:
        px, py = parent.winfo_rootx(), parent.winfo_rooty()
        pw, ph = parent.winfo_width(), parent.winfo_height()
    else:
        px, py, pw, ph = 0, 0, win.winfo_screenwidth(), win.winfo_screenheight()
    win.geometry(f"+{px + (pw - w) // 2}+{py + (ph - h) // 3}")


def cy_button(parent, text, cmd, danger=False, width=None):
    base = DRED if not danger else "#3a0010"
    b = tk.Button(parent, text=text, command=cmd, bg=base, fg=TXT, activebackground=RED,
                  activeforeground="#000", relief="flat", bd=0, font=FONT_B, padx=14, pady=6,
                  cursor="hand2", highlightthickness=1, highlightbackground=RED, width=width)
    b.bind("<Enter>", lambda e: b.config(bg=RED, fg="#000"))
    b.bind("<Leave>", lambda e: b.config(bg=base, fg=TXT))
    return b


def cy_entry(parent, show=None, width=34):
    return tk.Entry(parent, show=show, width=width, bg="#1a0008", fg=PINK, insertbackground=CYAN,
                    relief="flat", font=FONT, highlightthickness=1, highlightbackground=DRED,
                    highlightcolor=RED)


def cy_label(parent, text, fg=DIM, font=FONT, bg=None, **kw):
    return tk.Label(parent, text=text, fg=fg, bg=bg or parent["bg"], font=font, **kw)


def msg(parent, title, text, kind="info", ask=False):
    """Themed modal message. Returns True/False (only meaningful when ask=True)."""
    top = parent.winfo_toplevel()
    w = tk.Toplevel(top)
    w.title(title)
    w.configure(bg=BG)
    w.transient(top)
    w.resizable(False, False)
    color = {"error": RED, "alert": RED, "info": CYAN, "warn": PINK}.get(kind, CYAN)
    f = tk.Frame(w, bg=PANEL, highlightbackground=color, highlightthickness=2)
    f.pack(padx=3, pady=3)
    cy_label(f, f"// {title.upper()}", color, FONT_B, bg=PANEL).pack(anchor="w", padx=16, pady=(14, 4))
    cy_label(f, text, TXT, FONT, bg=PANEL, justify="left", wraplength=430).pack(padx=16, pady=8)
    result = [False]

    def done(v):
        result[0] = v
        w.destroy()

    bar = tk.Frame(f, bg=PANEL)
    bar.pack(pady=(4, 14))
    if ask:
        cy_button(bar, "CONFIRM", lambda: done(True), danger=True).pack(side="left", padx=6)
        cy_button(bar, "CANCEL", lambda: done(False)).pack(side="left", padx=6)
    else:
        cy_button(bar, "OK", lambda: done(True)).pack()
    w.bind("<Escape>", lambda e: done(False))
    center(w, top)
    w.wait_visibility()
    w.grab_set()
    top.wait_window(w)
    return result[0]


class FormDialog(tk.Toplevel):
    """fields: list of (key, label, kind, initial). kind: text | secret | multiline | choice:A|B"""

    def __init__(self, parent, title, fields, submit="SAVE", generator=False):
        top = parent.winfo_toplevel()
        super().__init__(top)
        self.result = None
        self.widgets = {}
        self.configure(bg=BG)
        self.title(title)
        self.transient(top)
        self.resizable(False, False)
        f = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        f.pack(padx=3, pady=3)
        cy_label(f, f"// {title.upper()}", RED, FONT_B, bg=PANEL).grid(row=0, column=0, columnspan=2,
                                                                       sticky="w", padx=16, pady=(14, 8))
        for i, (key, label, kind, initial) in enumerate(fields, start=1):
            cy_label(f, label, DIM, bg=PANEL).grid(row=i, column=0, sticky="ne", padx=(16, 8), pady=5)
            if kind.startswith("choice:"):
                var = tk.StringVar(value=initial or kind[7:].split("|")[0])
                w = ttk.Combobox(f, textvariable=var, values=kind[7:].split("|"), state="readonly", width=32)
                w.var = var
            elif kind == "multiline":
                w = tk.Text(f, width=34, height=4, bg="#1a0008", fg=PINK, insertbackground=CYAN,
                            relief="flat", font=FONT, highlightthickness=1, highlightbackground=DRED)
                w.insert("1.0", initial or "")
            else:
                w = cy_entry(f, show="*" if kind == "secret" else None)
                w.insert(0, initial or "")
            w.grid(row=i, column=1, sticky="w", padx=(0, 16), pady=5)
            self.widgets[key] = w
            if key == "secret" and generator:
                row = tk.Frame(f, bg=PANEL)
                row.grid(row=i + 100, column=1, sticky="w")
                cy_button(row, "GENERATE", lambda w=w: (w.delete(0, "end"), w.insert(0, generate_password()),
                                                         w.config(show=""))).pack(side="left", padx=(0, 6))
                cy_button(row, "SHOW/HIDE", lambda w=w: w.config(show="" if w.cget("show") else "*")).pack(side="left")
        bar = tk.Frame(f, bg=PANEL)
        bar.grid(row=500, column=0, columnspan=2, pady=14)
        cy_button(bar, submit, self.ok).pack(side="left", padx=6)
        cy_button(bar, "CANCEL", self.destroy, danger=True).pack(side="left", padx=6)
        self.bind("<Escape>", lambda e: self.destroy())
        center(self, top)
        self.wait_visibility()
        self.grab_set()
        first = next(iter(self.widgets.values()))
        first.focus_set()
        top.wait_window(self)

    def ok(self):
        out = {}
        for k, w in self.widgets.items():
            if isinstance(w, tk.Text):
                out[k] = w.get("1.0", "end").strip()
            elif isinstance(w, ttk.Combobox):
                out[k] = w.var.get()
            else:
                out[k] = w.get()
        self.result = out
        self.destroy()
