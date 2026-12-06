"""Setup, login, logout, idle timeout and window close."""

import tkinter as tk

from ..config import IDLE_LOGOUT_SECONDS
from ..validation import SQLI_RE, ValidationError
from .theme import DIM, DRED, FONT_B, PANEL, PINK, RED
from .widgets import cy_button, cy_entry, cy_label, msg


class AuthMixin:
    """First-run setup, login screen, logout and session timeout."""

    def reset_idle(self, event=None):
        if self.idle_job:
            self.after_cancel(self.idle_job)
        if self.user:
            self.idle_job = self.after(IDLE_LOGOUT_SECONDS * 1000, self.idle_logout)

    def idle_logout(self):
        if self.user:
            self.core.log(self.user["username"], "AUTO LOGOUT", "idle timeout")
            self.logout()
            msg(self, "session expired", "Logged out due to inactivity.", "warn")

    def show_setup(self):
        self.clear()
        self.glitch_title(self, "CRYPT//VAULT")
        cy_label(self, "FIRST RUN :: CREATE THE ADMIN ACCOUNT", PINK, FONT_B).pack(pady=(4, 14))
        box = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        box.pack(pady=10, ipadx=20, ipady=10)
        e = {}
        for label, key, show in (("ADMIN USERNAME", "u", None), ("PASSWORD", "p", "*"), ("CONFIRM", "c", "*")):
            cy_label(box, label, DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(12, 2))
            e[key] = cy_entry(box, show=show)
            e[key].pack(padx=24)
        cy_label(box, "Rules: 12+ chars, upper, lower, digit, symbol", DIM, ("Consolas", 9), bg=PANEL).pack(pady=(10, 0))
        status = cy_label(box, "", RED, bg=PANEL, wraplength=320)
        status.pack(pady=6)

        def go(event=None):
            try:
                u = e["u"].get().strip()
                if SQLI_RE.search(u):
                    self.core.report_injection("setup-form", "username", u)
                    raise ValidationError("Input rejected.")
                if e["p"].get() != e["c"].get():
                    raise ValidationError("Passwords do not match.")
                self.core.create_user(u, e["p"].get(), "Admin", actor="setup")
            except ValidationError as ex:
                status.config(text=str(ex))
                return
            msg(self, "ready", "Admin account created. Log in to continue.")
            self.show_login()
        cy_button(box, "INITIALIZE", go).pack(pady=(4, 14))
        self.bind("<Return>", go)
        e["u"].focus_set()

    def show_login(self):
        self.clear()
        self.unbind_all("<Any-KeyPress>")
        self.unbind_all("<Any-ButtonPress>")
        self.glitch_title(self, "CRYPT//VAULT")
        cy_label(self, "[ SECURE ACCESS TERMINAL ]", PINK, FONT_B).pack(pady=(0, 18))
        box = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        box.pack(pady=10, ipadx=24, ipady=10)
        cy_label(box, "USERNAME", DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(16, 2))
        eu = cy_entry(box)
        eu.pack(padx=24)
        cy_label(box, "PASSWORD", DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(12, 2))
        ep = cy_entry(box, show="*")
        ep.pack(padx=24)
        status = cy_label(box, "", RED, bg=PANEL, wraplength=320)
        status.pack(pady=10)

        def go(event=None):
            st, user, key, message = self.core.authenticate(eu.get().strip(), ep.get())
            if st == "ok":
                self.user, self.key = user, key
                self.show_main()
            else:
                status.config(text=message)
                ep.delete(0, "end")
        cy_button(box, "> AUTHENTICATE", go).pack(pady=(2, 8))
        cy_label(box, "no account yet?", DIM, ("Consolas", 9), bg=PANEL).pack()
        cy_button(box, "REGISTER", self.show_register).pack(pady=(4, 14))
        self.bind("<Return>", go)
        cy_label(self, "all activity is monitored and logged", DRED, ("Consolas", 9)).pack(side="bottom", pady=10)
        eu.focus_set()

    def show_register(self):
        """Self-registration screen. New accounts are always Staff."""
        self.clear()
        self.glitch_title(self, "CRYPT//VAULT")
        cy_label(self, "[ CREATE A STAFF ACCOUNT ]", PINK, FONT_B).pack(pady=(0, 14))
        box = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        box.pack(pady=10, ipadx=24, ipady=6)
        fields = {}
        for label, key, show in (("USERNAME", "u", None), ("PASSWORD", "p", "*"), ("CONFIRM PASSWORD", "c", "*")):
            cy_label(box, label, DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(12, 2))
            fields[key] = cy_entry(box, show=show)
            fields[key].pack(padx=24)
        cy_label(box, "Username: 3-32 letters/digits/._-\nPassword: 12+ chars, upper, lower, digit, symbol",
                 DIM, ("Consolas", 9), bg=PANEL, justify="left").pack(pady=(10, 0))
        status = cy_label(box, "", RED, bg=PANEL, wraplength=320)
        status.pack(pady=6)

        def register(event=None):
            username = fields["u"].get().strip()
            try:
                if SQLI_RE.search(username):
                    self.core.report_injection("register-form", "username", username)
                    raise ValidationError("Input rejected.")
                if fields["p"].get() != fields["c"].get():
                    raise ValidationError("Passwords do not match.")
                self.core.register_user(username, fields["p"].get())
            except ValidationError as ex:
                status.config(text=str(ex))
                return
            msg(self, "registered", "Account created. You can log in now.")
            self.show_login()

        row = tk.Frame(box, bg=PANEL)
        row.pack(pady=(4, 14))
        cy_button(row, "CREATE ACCOUNT", register).pack(side="left", padx=4)
        cy_button(row, "BACK", self.show_login, danger=True).pack(side="left", padx=4)
        self.bind("<Return>", register)
        fields["u"].focus_set()

    def logout(self):
        if self.user:
            self.core.log(self.user["username"], "LOGOUT", "")
        self.user = self.key = None
        if self.idle_job:
            self.after_cancel(self.idle_job)
        self.show_login()

    def on_close(self):
        if self.user:
            self.core.log(self.user["username"], "LOGOUT", "window closed")
        self.core.close()
        self.destroy()
