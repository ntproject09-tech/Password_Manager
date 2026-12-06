"""BACKUP tab (Admin): encrypted backup and restore."""

from datetime import datetime
import tkinter as tk
from tkinter import filedialog

from ..validation import ValidationError
from .theme import BG, DIM, FONT_B, RED
from .widgets import FormDialog, cy_button, cy_label, msg


class BackupTabMixin:
    """Backup and restore tab (Admin only)."""

    def build_backup(self, nb):
        f = self.tab(nb, "BACKUP")
        cy_label(f, "ENCRYPTED BACKUP / RESTORE", RED, FONT_B).pack(anchor="w", padx=20, pady=(20, 4))
        cy_label(f, "Backups are sealed with AES-256-GCM using a passphrase you choose.\n"
                    "Restoring REPLACES the current database and logs everyone out.",
                 DIM, justify="left").pack(anchor="w", padx=20, pady=(0, 14))

        def do_backup():
            d = FormDialog(self, "backup passphrase", [("p", "PASSPHRASE", "secret", ""),
                                                       ("c", "CONFIRM", "secret", "")], "NEXT")
            if not d.result:
                return
            if d.result["p"] != d.result["c"]:
                msg(self, "rejected", "Passphrases do not match.", "error")
                return
            name = f"cryptvault_{datetime.now():%Y%m%d_%H%M%S}.cvbak"
            dest = filedialog.asksaveasfilename(defaultextension=".cvbak", initialfile=name,
                                                filetypes=[("CryptVault backup", "*.cvbak")])
            if not dest:
                return
            try:
                self.core.backup(dest, d.result["p"], self.user["username"])
                msg(self, "backup complete", f"Saved:\n{dest}")
            except (ValidationError, OSError) as ex:
                msg(self, "failed", str(ex), "error")

        def do_restore():
            src = filedialog.askopenfilename(filetypes=[("CryptVault backup", "*.cvbak"), ("All", "*.*")])
            if not src:
                return
            d = FormDialog(self, "backup passphrase", [("p", "PASSPHRASE", "secret", "")], "RESTORE")
            if not d.result:
                return
            if not msg(self, "confirm restore", "This overwrites ALL current data. Continue?", "warn", ask=True):
                return
            try:
                self.core.restore(src, d.result["p"], self.user["username"])
            except (ValidationError, OSError) as ex:
                msg(self, "failed", str(ex), "error")
                return
            self.user = self.key = None
            self.show_login()
            msg(self, "restored", "Database restored. Please log in again.")

        row = tk.Frame(f, bg=BG)
        row.pack(anchor="w", padx=20)
        cy_button(row, "CREATE BACKUP", do_backup).pack(side="left", padx=(0, 8))
        cy_button(row, "RESTORE BACKUP", do_restore, True).pack(side="left")
