# renames 3 tables so the services give a 500 error (for the 500 demo)
import sqlite3
c = sqlite3.connect('/app/data/security.db')
for t in ('user_mfa', 'logs', 'notification_deliveries'):
    c.execute(f'ALTER TABLE {t} RENAME TO {t}_bak')
c.commit()
print('renamed to *_bak:', [r[0] for r in c.execute("select name from sqlite_master where type='table' and name like '%_bak'")])
