"""MY ACCOUNT tab: change master password."""


from ..config import IDLE_LOGOUT_SECONDS, LOCKOUT_SECONDS, MAX_FAILED_ATTEMPTS, PBKDF2_ITERATIONS
from ..validation import ValidationError
from .theme import CYAN, DIM, FONT_B, RED
from .widgets import FormDialog, cy_button, cy_label, msg


class AccountTabMixin:
    """Account tab (all roles)."""

    def build_account(self, nb):
        f = self.tab(nb, "MY ACCOUNT")
        cy_label(f, "CHANGE MASTER PASSWORD", RED, FONT_B).pack(anchor="w", padx=20, pady=(20, 4))
        cy_label(f, "Your whole vault is re-encrypted under the new password.", DIM).pack(anchor="w", padx=20, pady=(0, 10))

        def change():
            d = FormDialog(self, "change password", [("old", "CURRENT", "secret", ""), ("new", "NEW", "secret", ""),
                                                     ("con", "CONFIRM", "secret", "")], "CHANGE")
            if not d.result:
                return
            try:
                if d.result["new"] != d.result["con"]:
                    raise ValidationError("New passwords do not match.")
                self.key = self.core.change_password(self.user, d.result["old"], d.result["new"], self.key)
                msg(self, "done", "Password changed. Vault re-encrypted.")
            except ValidationError as ex:
                msg(self, "rejected", str(ex), "error")
        cy_button(f, "CHANGE PASSWORD", change).pack(anchor="w", padx=20)
        info = (f"\nUSER     : {self.user['username']}\nROLE     : {self.user['role']}\n"
                f"CREATED  : {self.user['created']}\n\nSECURITY\n"
                f"  login hash : PBKDF2-SHA256 x{PBKDF2_ITERATIONS:,} + salt\n"
                f"  vault key  : scrypt -> AES-256-GCM\n"
                f"  lockout    : {MAX_FAILED_ATTEMPTS} fails = {LOCKOUT_SECONDS // 60} min\n"
                f"  idle logout: {IDLE_LOGOUT_SECONDS // 60} min")
        cy_label(f, info, CYAN, justify="left").pack(anchor="w", padx=20, pady=20)
