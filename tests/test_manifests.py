from tridentguard.manifests import parse_all


def test_requirements_pins_and_specifiers():
    text = "flask==2.0.1\nrequests>=2.0  # comment\nPyYAML[extra]==5.3.1\n-e .\ngit+https://x/y.git\n"
    pkgs = parse_all({"requirements.txt": text})
    names = {p.name: p.version for p in pkgs}
    assert names == {"flask": "2.0.1", "requests": None, "pyyaml": "5.3.1"}
    assert all(p.ecosystem == "PyPI" for p in pkgs)
    assert [p.line for p in pkgs] == [1, 2, 3]


def test_package_json_exact_versions_only():
    text = '{"dependencies": {"express": "4.17.1", "lodash": "^4.17.15", "local": "file:../x"}, "devDependencies": {"jest": "27.0.0"}}'
    pkgs = parse_all({"package.json": text})
    byname = {p.name: p for p in pkgs}
    assert byname["express"].version == "4.17.1"
    assert byname["lodash"].version is None
    assert "local" not in byname
    assert byname["jest"].dev is True


def test_go_mod_block_and_indirect():
    text = "module x\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/text v0.3.0 // indirect\n)\nrequire github.com/stretchr/testify v1.8.0\n"
    pkgs = parse_all({"go.mod": text})
    assert {(p.name, p.version) for p in pkgs} == {
        ("github.com/gin-gonic/gin", "v1.9.0"), ("github.com/stretchr/testify", "v1.8.0")}


def test_broken_manifest_does_not_raise():
    assert parse_all({"package.json": "{not json"}) == []
