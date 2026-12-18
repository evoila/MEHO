# Fixtures for meho-sql-string.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import sqlalchemy
from sqlalchemy import select, text


async def built_statements(session, conn, tenant_id, name, table):
    # ruleid: meho-sql-string-built
    await session.execute(text(f"SELECT * FROM targets WHERE name = '{name}'"))
    # ruleid: meho-sql-string-built
    await session.execute(sqlalchemy.text("DELETE FROM targets WHERE tenant_id = '%s'" % tenant_id))
    # ruleid: meho-sql-string-built
    text("SELECT * FROM " + table)
    # ruleid: meho-sql-string-built
    text("SELECT * FROM {t}".format(t=table))
    # ruleid: meho-sql-string-built
    await conn.exec_driver_sql(f"DROP TABLE {table}")
    # ruleid: meho-sql-string-built
    await conn.fetch("SELECT * FROM t WHERE n = " + name)
    cursor = conn.cursor()
    # ruleid: meho-sql-string-built
    cursor.execute("SELECT * FROM t WHERE n = '%s'" % name)


async def bound_statements(session, tenant_id, name):
    # ok: meho-sql-string-built
    await session.execute(text("SELECT * FROM targets WHERE name = :name"), {"name": name})
    # ok: meho-sql-string-built
    await session.execute(select(Target).where(Target.tenant_id == tenant_id))
    # ok: meho-sql-string-built
    await session.execute(select(Target).where(Target.name.ilike(f"%{name}%", escape="\\")))
    # ok: meho-sql-string-built
    text("")


def not_sql(console, name):
    # ok: meho-sql-string-built
    console.print(f"hello {name}")
    # ok: meho-sql-string-built
    _text(f"The name of the {name}.")
