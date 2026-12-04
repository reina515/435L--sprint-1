# zips the files of one service into target/ without the build files
# run: python tools/package_service.py <service> <version>
import os
import sys
import zipfile

SKIP_DIRS = {"target", ".pybuilder", "__pycache__", ".pytest_cache", ".git"}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# makes the zip
def main():
    service = sys.argv[1]
    version = sys.argv[2] if len(sys.argv) > 2 else "2.0.0"
    out_dir = os.path.join(ROOT, service, "target")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"{service}-{version}.zip")
    base = os.path.join(ROOT, service)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for r, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for f in files:
                if f.endswith(".pyc") or f.endswith(".zip"):
                    continue
                full = os.path.join(r, f)
                zf.write(full, os.path.relpath(full, ROOT))
    print(f"Created {os.path.relpath(out, ROOT)} ({os.path.getsize(out)} bytes)")


if __name__ == "__main__":
    main()
