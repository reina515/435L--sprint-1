# prints the tables and row counts of the database in the container
import sqlite3, os
p = '/app/data/security.db'
print('exists:', os.path.exists(p), 'size:', os.path.getsize(p) if os.path.exists(p) else 0)
c = sqlite3.connect(p)
for (t,) in c.execute("select name from sqlite_master where type='table' order by 1").fetchall():
    print(f'{t:28}', c.execute(f'select count(*) from "{t}"').fetchone()[0])
