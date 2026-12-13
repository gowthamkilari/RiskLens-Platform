"""Creates a .env file with random secrets. Will not overwrite an existing one."""
import secrets
import stat
from pathlib import Path

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def main() -> None:
    if ENV_PATH.exists():
        print(".env already exists, leaving it alone")
        return

    admin_password = f"Adm-{secrets.token_hex(8)}-x9"
    lines = [
        f"POSTGRES_PASSWORD={secrets.token_hex(16)}",
        f"DB_SERVICE_PASSWORD={secrets.token_hex(16)}",
        f"JWT_SECRET={secrets.token_hex(32)}",
        f"INTERNAL_TOKEN={secrets.token_hex(32)}",
        "ADMIN_USERNAME=admin",
        f"ADMIN_PASSWORD={admin_password}",
        "GATEWAY_PORT=8000",
    ]
    ENV_PATH.write_text("\n".join(lines) + "\n")
    try:
        ENV_PATH.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass  # not every filesystem supports this

    print("Created .env")
    print(f"Admin login: admin / {admin_password}")


if __name__ == "__main__":
    main()
