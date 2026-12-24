"""Verify an unpacked Netaro source kit without running its build scripts."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile


def require(condition, label):
    if not condition:
        raise SystemExit(f"Source verification failed: {label}")


def verify_aports(root, images):
    inventory = json.loads((root / "alpine.json").read_text())
    require(inventory.keys() == images.keys(), "Alpine image list")
    recipes = set()
    for name, packages in inventory.items():
        db = root / "metadata" / (name.replace(":", "-") + ".apkdb")
        rows = [dict(line.split(":", 1) for line in block.splitlines()
                     if line[:2] in ("P:", "V:", "o:", "c:", "L:", "U:", "A:"))
                for block in db.read_text().strip().split("\n\n")]
        require(rows and rows == packages, name)
        recipes.update((p["o"], p["c"]) for p in packages)

    external = set()
    for origin, commit in sorted(recipes):
        with tarfile.open(root / "aports" / f"{origin}-{commit}.tar.gz") as archive:
            recipe, = [m for m in archive if m.name.endswith(f"/{origin}/APKBUILD")]
            require(commit in recipe.name, recipe.name)
            body = archive.extractfile(recipe).read().decode()
            section = re.search(r'^sha512sums="([^"]*)"', body, re.M)
            if not section:
                require(origin in ("alpine-base", "krb5-conf"), origin)
                continue
            local = {m.name: m for m in archive if m.isfile()}
            for line in section[1].strip().splitlines():
                digest, filename = line.split()
                path = recipe.name.removesuffix("APKBUILD") + filename
                if path in local:
                    data = archive.extractfile(local[path]).read()
                else:
                    external.add((digest, filename))
                    data = (root / "distfiles" / filename).read_bytes()
                require(hashlib.sha512(data).hexdigest() == digest, filename)
    require(sorted(external) == [tuple(v) for v in json.loads(
        (root / "distfiles.json").read_text())], "distfile inventory")
    print(f"{len(recipes)} Alpine recipes, {len(external)} upstream files")


def verify_modules(root):
    required = set()
    for file in (root / "metadata").glob("*.info"):
        for line in file.read_text().splitlines():
            if line.startswith("\tdep\t"):
                _, path, version, checksum = line.split()
                required.add((file.stem, path, version, checksum))
    modules = json.loads((root / "modules.json").read_text())
    for module in modules:
        path, version = module["path"], module["version"]
        digest = hashlib.sha256()
        with zipfile.ZipFile(root / module["file"]) as archive:
            for name in sorted(archive.namelist()):
                value = hashlib.sha256(archive.read(name)).hexdigest()
                digest.update(f"{value}  {name}\n".encode())
        checksum = "h1:" + base64.b64encode(digest.digest()).decode()
        require(checksum == module["sum"], path)
        require(any((root / "notices" / Path(module["file"]).stem).glob("*")), path)
        for binary in module["used"]:
            required.remove((binary, path, version, checksum))
    require(not required, required)
    print(f"{len(modules)} Go modules")


def verify(root):
    files = {f.relative_to(root).as_posix() for f in root.rglob("*") if f.is_file()}
    files.remove("SHA256SUMS")
    for line in (root / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(name in files and not (root / name).is_symlink(), name)
        files.remove(name)
        require(hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name)
    require(not files, files)
    images = json.loads((root / "images.json").read_text())
    pins = (Path(__file__).resolve().parents[1] / "internal/domain/release.go").read_text()
    expected = set(re.findall(r'sha256:[a-f0-9]{64}', pins))
    for image in images.values():
        platform = pins.split(f'"{image["arch"]}": {{', 1)[1].split("\n\t},", 1)[0]
        pair = 'Index: "{index}", Config: "{config}"'.format(**image)
        require(pair in platform, pair)
    actual = {item[k] for item in images.values() for k in ("index", "config")}
    require(expected and actual == expected and len(actual) == 2 * len(images), "image pins")
    verify_aports(root, images)
    verify_modules(root)
    print(f"{len(images)} images verified against release.go")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
