from tridentguard import secrets
from tridentguard.manifests import parse_all


def test_secret_patterns_and_placeholders():
    files = {
        "src/config.py": 'AWS = "AKIAIOSFODNN7EXAMPLE"\nPASSWORD = "changeme"\nAPI_KEY = "q8Zt3kLm9PxR2vWn7Yb4Jc6Hd"\n',
        "src/db.py": 'URL = "postgres://app:S3cretPassw0rd@db/app"\n',
        "tests/test_db.py": 'URL = "postgres://app:S3cretPassw0rd@db/app"\n',
        "README.md": 'AWS = "AKIAIOSFODNN7EXAMPLE"\n',
        "deploy/key.pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n",
    }
    found = secrets.scan(files)
    by_file = {(f.file, f.severity.value) for f in found}
    assert ("src/config.py", "high") in by_file          # AWS key
    assert ("src/config.py", "medium") in by_file        # random-looking api key
    assert ("src/db.py", "high") in by_file
    assert ("tests/test_db.py", "low") in by_file        # test code is downgraded, not hidden
    assert not any(f.file == "README.md" for f in found)
    assert "changeme" not in " ".join(f.detail for f in found)
    assert all("AKIAIOSFODNN7EXAMPLE" not in f.detail for f in found)   # masked


def test_lockfile_parsers():
    files = {
        "yarn.lock": '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.12.3"\n\nlodash@^4.17.15:\n  version "4.17.19"\n',
        "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  '@types/node@20.1.0':\n    resolution: {}\n  /axios@0.21.1:\n    resolution: {}\n",
        "poetry.lock": '[[package]]\nname = "Flask"\nversion = "2.0.1"\ngroups = ["main"]\n[[package]]\nname = "pytest"\nversion = "7.0.0"\ngroups = ["dev"]\n',
        "Pipfile.lock": '{"default": {"requests": {"version": "==2.25.1"}}, "develop": {}}',
        "Cargo.lock": '[[package]]\nname = "serde"\nversion = "1.0.100"\nsource = "registry+x"\n[[package]]\nname = "me"\nversion = "0.1.0"\n',
        "Cargo.toml": '[dependencies]\nserde = "=1.0.100"\ntokio = { version = "1" }\n',
    }
    got = {(p.ecosystem, p.name, p.version, p.dev, p.direct) for p in parse_all(files)}
    assert ("npm", "@babel/core", "7.12.3", False, False) in got
    assert ("npm", "lodash", "4.17.19", False, False) in got
    assert ("npm", "@types/node", "20.1.0", False, False) in got
    assert ("npm", "axios", "0.21.1", False, False) in got
    assert ("PyPI", "flask", "2.0.1", False, False) in got
    assert ("PyPI", "pytest", "7.0.0", True, False) in got
    assert ("PyPI", "requests", "2.25.1", False, False) in got
    assert ("crates.io", "serde", "1.0.100", False, False) in got
    assert ("crates.io", "serde", "1.0.100", False, True) in got
    assert ("crates.io", "tokio", None, False, True) in got
    assert not any(n == "me" for _, n, *_ in got)
