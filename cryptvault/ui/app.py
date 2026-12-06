"""Main application window: styling, alerts, tab container."""

import tkinter as tk
from tkinter import ttk

from .theme import BG, CYAN, DIM, DRED, FONT, FONT_B, PANEL, PINK, RED, TXT
from .widgets import center, cy_button, cy_label, msg
from ..database import VaultCore
from .account_tab import AccountTabMixin
from .auth_views import AuthMixin
from .backup_tab import BackupTabMixin
from .log_tab import LogTabMixin
from .users_tab import UsersTabMixin
from .vault_tab import VaultTabMixin


class App(AuthMixin, VaultTabMixin, AccountTabMixin, UsersTabMixin, LogTabMixin, BackupTabMixin, tk.Tk):
    """Main window. Screens and tabs live in the mixin modules."""

    def __init__(self):
        super().__init__()
        self.core = VaultCore()
        self.core.on_alert = self.intrusion_alert
        self.user = None
        self.key = None
        self.idle_job = None
        self.title("CRYPT//VAULT")
        self.configure(bg=BG)
        self.geometry("980x640")
        self.minsize(900, 600)
        self.setup_style()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show_login() if self.core.has_users() else self.show_setup()

    def setup_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=BG, foreground=TXT, font=FONT)
        st.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TXT,
                     rowheight=26, borderwidth=0)
        st.map("Treeview", background=[("selected", RED)], foreground=[("selected", "#000")])
        st.configure("Treeview.Heading", background="#1a0008", foreground=RED, font=FONT_B, relief="flat")
        st.map("Treeview.Heading", background=[("active", DRED)])
        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background="#14040a", foreground=DIM, padding=(16, 8), font=FONT_B)
        st.map("TNotebook.Tab", background=[("selected", RED)], foreground=[("selected", "#000")])
        st.configure("TCombobox", fieldbackground="#1a0008", background=DRED, foreground=PINK,
                     arrowcolor=RED, selectbackground="#1a0008", selectforeground=PINK)
        st.configure("Vertical.TScrollbar", background=DRED, troughcolor=BG, arrowcolor=RED, borderwidth=0)
        self.option_add("*TCombobox*Listbox.background", "#1a0008")
        self.option_add("*TCombobox*Listbox.foreground", PINK)
        self.option_add("*TCombobox*Listbox.selectBackground", RED)

    def clear(self):
        for w in self.winfo_children():
            w.destroy()

    def glitch_title(self, parent, text, size=26):
        c = tk.Canvas(parent, bg=BG, height=size * 2 + 10, highlightthickness=0)
        c.pack(fill="x", pady=(10, 0))
        c.update_idletasks()

        def draw(event=None):
            c.delete("all")
            x = c.winfo_width() // 2
            y = size + 8
            f = ("Consolas", size, "bold")
            c.create_text(x - 3, y, text=text, fill=CYAN, font=f)
            c.create_text(x + 3, y + 1, text=text, fill=DRED, font=f)
            c.create_text(x, y, text=text, fill=RED, font=f)
            for ly in range(0, size * 2 + 10, 4):                    # scanlines
                c.create_line(0, ly, c.winfo_width(), ly, fill="#000000", stipple="gray25")
        c.bind("<Configure>", draw)
        return c

    def intrusion_alert(self, message):
        w = tk.Toplevel(self)
        w.title("INTRUSION ALERT")
        w.configure(bg=RED)
        w.attributes("-topmost", True)
        lab_t = tk.Label(w, text="\u26A0  INTRUSION ALERT  \u26A0", bg=RED, fg="#000", font=("Consolas", 20, "bold"))
        lab_t.pack(padx=40, pady=(24, 8))
        lab_m = tk.Label(w, text=message, bg=RED, fg="#000", font=FONT_B, wraplength=460, justify="center")
        lab_m.pack(padx=30, pady=6)
        tk.Button(w, text="ACKNOWLEDGE", command=w.destroy, bg="#000", fg=RED, activebackground="#222",
                  activeforeground=RED, relief="flat", font=FONT_B, padx=20, pady=6).pack(pady=(10, 24))
        center(w, self)
        try:
            self.bell()
        except tk.TclError:
            pass

        def flash(n=0):
            if not w.winfo_exists():
                return
            c = RED if n % 2 == 0 else "#000"
            f = "#000" if n % 2 == 0 else RED
            for x in (w, lab_t, lab_m):
                x.config(bg=c)
            lab_t.config(fg=f)
            lab_m.config(fg=f)
            if n < 11:
                w.after(250, flash, n + 1)
        flash()

    def show_main(self):
        self.clear()
        self.unbind("<Return>")
        self.bind_all("<Any-KeyPress>", self.reset_idle)
        self.bind_all("<Any-ButtonPress>", self.reset_idle)
        self.reset_idle()
        is_admin = self.user["role"] == "Admin"

        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=14, pady=(10, 4))
        cy_label(head, "CRYPT//VAULT", RED, ("Consolas", 18, "bold")).pack(side="left")
        cy_button(head, "LOGOUT", self.logout, danger=True).pack(side="right")
        cy_label(head, f"{self.user['username']}  [{self.user['role'].upper()}]", CYAN, FONT_B).pack(side="right", padx=14)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=14, pady=(4, 14))
        self.build_vault(nb)
        self.build_account(nb)
        if is_admin:
            self.build_users(nb)
            self.build_log(nb, "AUDIT LOG", None)
            self.build_log(nb, "ALERTS", "ALERT")
            self.build_backup(nb)
        if is_admin and self.core.get_log("ALERT", 1):
            n = len(self.core.get_log("ALERT", 1000))
            self.after(300, lambda: msg(self, "security notice",
                                        f"{n} intrusion alert(s) are on record.\nReview the ALERTS tab.", "alert"))

    def tab(self, nb, title):
        f = tk.Frame(nb, bg=BG)
        nb.add(f, text=f" {title} ")
        return f

    def make_tree(self, parent, cols, widths):
        wrap = tk.Frame(parent, bg=BG)
        tree = ttk.Treeview(wrap, columns=[c[0] for c in cols], show="headings", selectmode="browse")
        for (cid, label), wdt in zip(cols, widths):
            tree.heading(cid, text=label)
            tree.column(cid, width=wdt, anchor="w")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        tree.tag_configure("alert", foreground=RED)
        tree.tag_configure("warn", foreground=PINK)
        return wrap, tree
