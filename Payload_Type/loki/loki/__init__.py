from importlib import import_module, invalidate_caches
from pathlib import Path
import glob

try:
    import mythic_container as _mythic_container
except ModuleNotFoundError as _error:
    if _error.name != "mythic_container":
        raise
else:
    _current = Path(__file__)
    invalidate_caches()
    for _file in glob.glob(str(_current.parent / "agent_functions" / "*.py")):
        if not _file.endswith("__init__.py"):
            _module = import_module(f"{__name__}.agent_functions.{Path(_file).stem}")
            for _name in dir(_module):
                if not _name.startswith("__"):
                    globals()[_name] = getattr(_module, _name)
