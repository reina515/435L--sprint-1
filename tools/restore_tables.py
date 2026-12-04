# puts the 3 tables back after the 500 demo
import sqlite3
c = sqlite3.connect('/app/data/security.db')
for t in ('user_mfa', 'logs', 'notification_deliveries'):
    c.execute(f'ALTER TABLE {t}_bak RENAME TO {t}')
c.commit()
print('restored:', [r[0] for r in c.execute("select name from sqlite_master where type='table' and name in ('user_mfa','logs','notification_deliveries')")])
