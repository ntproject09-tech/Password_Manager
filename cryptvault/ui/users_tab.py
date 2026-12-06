"""USERS tab (Admin): create, unlock and delete users."""

import time
import tkinter as tk

from ..validation import SQLI_RE, ValidationError
from .theme import BG
from .widgets import FormDialog, cy_button, msg


class UsersTabMixin:
    """User management tab (Admin only)."""

    def build_users(self, nb):
        f = self.tab(nb, "USERS")
        wrap, tree = self.make_tree(f, [("u", "USERNAME"), ("r", "ROLE"), ("f", "FAILED"), ("s", "STATUS"),
                                        ("c", "CREATED")], [200, 100, 80, 220, 200])
        wrap.pack(fill="both", expand=True, padx=6, pady=10)

        def refresh():
            tree.delete(*tree.get_children())
            for u in self.core.list_users():
                locked = u["locked_until"] > time.time()
                tree.insert("", "end", iid=str(u["id"]), tags=("alert",) if locked else (),
                            values=(u["username"], u["role"], u["failed"],
                                    "LOCKED" if locked else "active", u["created"]))

        def add():
            d = FormDialog(self, "new user", [("u", "USERNAME", "text", ""), ("p", "PASSWORD", "secret", ""),
                                              ("r", "ROLE", "choice:Staff|Admin", "Staff")], "CREATE")
            if not d.result:
                return
            try:
                if SQLI_RE.search(d.result["u"]):
                    self.core.report_injection(self.user["username"], "new username", d.result["u"])
                    raise ValidationError("Input rejected.")
                self.core.create_user(d.result["u"].strip(), d.result["p"], d.result["r"], self.user["username"])
            except ValidationError as ex:
                msg(self, "rejected", str(ex), "error")
            refresh()

        def sel():
            s = tree.selection()
            if not s:
                msg(self, "no selection", "Select a user first.", "warn")
                return None
            return int(s[0])

        def unlock():
            uid = sel()
            if uid:
                self.core.unlock_user(uid, self.user["username"])
                refresh()

        def delete():
            uid = sel()
            if not uid:
                return
            if uid == self.user["id"]:
                msg(self, "denied", "You cannot delete your own account.", "error")
                return
            if msg(self, "confirm", "Delete this user AND all of their vault entries?", "warn", ask=True):
                try:
                    self.core.delete_user(uid, self.user["username"])
                except ValidationError as ex:
                    msg(self, "denied", str(ex), "error")
                refresh()

        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(0, 10))
        cy_button(bar, "+ NEW USER", add).pack(side="left", padx=4)
        cy_button(bar, "UNLOCK", unlock).pack(side="left", padx=4)
        cy_button(bar, "DELETE", delete, True).pack(side="left", padx=4)
        cy_button(bar, "REFRESH", refresh).pack(side="left", padx=4)
        refresh()
