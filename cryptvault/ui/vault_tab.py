"""VAULT tab: add, edit, reveal, copy and delete entries."""

import tkinter as tk

from ..config import CLIPBOARD_CLEAR_SECONDS
from ..validation import SQLI_RE, ValidationError
from .theme import BG, CYAN, FONT_B
from .widgets import FormDialog, cy_button, cy_entry, cy_label, msg


class VaultTabMixin:
    """The password vault tab (all roles)."""

    def build_vault(self, nb):
        f = self.tab(nb, "VAULT")
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", pady=10, padx=6)
        cy_label(bar, "SEARCH>", CYAN, FONT_B).pack(side="left")
        search = cy_entry(bar, width=26)
        search.pack(side="left", padx=8)
        wrap, tree = self.make_tree(f, [("site", "SITE"), ("login", "LOGIN"), ("created", "CREATED")], [300, 280, 200])
        wrap.pack(fill="both", expand=True, padx=6)

        def refresh(*_):
            tree.delete(*tree.get_children())
            q = search.get()
            if SQLI_RE.search(q):
                self.core.report_injection(self.user["username"], "search", q)
                return
            for r in self.core.list_entries(self.user, q[:60]):
                tree.insert("", "end", iid=str(r["id"]), values=(r["site"], r["login"], r["created"]))
        search.bind("<KeyRelease>", refresh)

        def selected():
            s = tree.selection()
            if not s:
                msg(self, "no selection", "Select an entry first.", "warn")
                return None
            return int(s[0])

        def add():
            d = FormDialog(self, "new entry", [("site", "SITE", "text", ""), ("login", "LOGIN", "text", ""),
                                               ("secret", "PASSWORD", "secret", ""),
                                               ("notes", "NOTES", "multiline", "")], "ADD", generator=True)
            if d.result:
                self.safe(lambda: self.core.add_entry(self.user, self.key, d.result["site"], d.result["login"],
                                                      d.result["secret"], d.result["notes"]),
                          fields=d.result)
                refresh()

        def edit():
            eid = selected()
            if eid is None:
                return
            try:
                cur = self.core.get_entry(self.user, self.key, eid, "EDIT-OPEN")
            except ValidationError as ex:
                msg(self, "error", str(ex), "error")
                return
            d = FormDialog(self, "edit entry", [("site", "SITE", "text", cur["site"]),
                                                ("login", "LOGIN", "text", cur["login"]),
                                                ("secret", "PASSWORD", "secret", cur["secret"]),
                                                ("notes", "NOTES", "multiline", cur["notes"])],
                           "UPDATE", generator=True)
            if d.result:
                self.safe(lambda: self.core.update_entry(self.user, self.key, eid, d.result["site"],
                                                         d.result["login"], d.result["secret"], d.result["notes"]),
                          fields=d.result)
                refresh()

        def reveal():
            eid = selected()
            if eid is None:
                return
            try:
                e = self.core.get_entry(self.user, self.key, eid, "REVEALED")
            except ValidationError as ex:
                msg(self, "error", str(ex), "error")
                return
            msg(self, e["site"], f"LOGIN    : {e['login']}\nPASSWORD : {e['secret']}\nNOTES    : {e['notes'] or '-'}")

        def copy():
            eid = selected()
            if eid is None:
                return
            try:
                e = self.core.get_entry(self.user, self.key, eid, "COPIED")
            except ValidationError as ex:
                msg(self, "error", str(ex), "error")
                return
            self.clipboard_clear()
            self.clipboard_append(e["secret"])
            self.after(CLIPBOARD_CLEAR_SECONDS * 1000, self.clear_clipboard)
            msg(self, "copied", f"Password copied. Clipboard clears in {CLIPBOARD_CLEAR_SECONDS}s.")

        def delete():
            eid = selected()
            if eid is not None and msg(self, "confirm", "Delete this entry permanently?", "warn", ask=True):
                self.core.delete_entry(self.user, eid)
                refresh()

        btns = tk.Frame(f, bg=BG)
        btns.pack(fill="x", pady=10, padx=6)
        for text, cmd, danger in (("+ ADD", add, False), ("EDIT", edit, False), ("REVEAL", reveal, False),
                                  ("COPY PASS", copy, False), ("DELETE", delete, True)):
            cy_button(btns, text, cmd, danger).pack(side="left", padx=4)
        refresh()

    def clear_clipboard(self):
        try:
            self.clipboard_clear()
            self.clipboard_append("")
        except tk.TclError:
            pass

    def safe(self, fn, fields=None):
        """Run a core call; show validation errors and report SQLi attempts."""
        try:
            fn()
        except ValidationError as ex:
            if "blocked SQL" in str(ex) and fields:
                for k, v in fields.items():
                    if k in ("site", "login") and SQLI_RE.search(v):
                        self.core.report_injection(self.user["username"], k, v)
            msg(self, "rejected", str(ex), "error")
