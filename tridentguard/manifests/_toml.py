try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # noqa: F401

loads = tomllib.loads
