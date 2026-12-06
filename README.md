# CRYPT//VAULT

Cyberpunk password manager (Python, tkinter, SQLite, AES-256-GCM).

## Accounts
- First launch: create the Admin account.
- Anyone can press REGISTER on the login screen; self-registered accounts are always Staff.
- Admins can also create users (Staff or Admin) in the USERS tab.

## Run
    pip install -r requirements.txt
    python main.py

## Project structure
    main.py                     entry point
    requirements.txt
    cryptvault/
        config.py               settings (DB path, lockout limits, timers)
        validation.py           input validation, SQL-injection patterns, password rules
        security.py             salted hashing, key derivation, AES-256-GCM
        database.py             VaultCore: users, login/lockout, audit, alerts, vault, backup/restore
        ui/
            theme.py            red/black colours and fonts
            widgets.py          buttons, entries, message box, form dialog
            app.py              main window, alert popup, tab container
            auth_views.py       first-run setup, login, logout, idle timeout
            vault_tab.py        VAULT tab
            account_tab.py      MY ACCOUNT tab
            users_tab.py        USERS tab (Admin)
            log_tab.py          AUDIT LOG + ALERTS tabs (Admin)
            backup_tab.py       BACKUP tab (Admin)

## Feature -> file
    1 Secure login (salted hash) ... security.py, database.py (authenticate)
    2 Password rules + lockout ..... validation.py (password_problems), config.py, database.py
    3 Roles (Admin / Staff) ........ database.py (role column), ui/app.py (show_main)
    4 Audit log .................... database.py (log), ui/log_tab.py
    5 Intrusion alert .............. database.py (alert), ui/app.py (intrusion_alert)
    6 AES encryption ............... security.py, database.py (entries)
    7 Backup and restore ........... database.py, ui/backup_tab.py
    8 Input validation / SQLi ...... validation.py, parameterized queries in database.py
