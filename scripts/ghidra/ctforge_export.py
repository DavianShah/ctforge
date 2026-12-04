# Ghidra Headless post-script: export versioned program metadata as JSON.
#
# Invoked by analyzeHeadless after import/analysis, e.g.:
#   analyzeHeadless <proj_loc> <proj_name> -import <bin> \
#       -postScript ctforge_export.py <output_json> [schema_version]
#
# CTFORGE treats this script as a separate artifact. It communicates only
# through the documented files/JSON contract (no network, no shell). The output
# is a single JSON document with a `schema_version` so the adapter can detect
# incompatible exports.
#
# Runtime: written to run under Ghidra's bundled Jython 2.7 *and* PyGhidra
# (Python 3). It deliberately avoids Python-3-only syntax/APIs (e.g.
# `os.makedirs(exist_ok=...)`, f-strings) so it works under stock Ghidra
# without a separately installed PyGhidra environment.
#
# Validated against Ghidra 11.4.2 (Jython 2.7.4). See
# ctforge-docs/docs/release-readiness-audit for the validation record.

# @category CTFORGE

import json
import os


SCHEMA_VERSION_DEFAULT = 1
MAX_FUNCTIONS = 50000
MAX_EXPORTS = 5000


def get_argument(index, default=None):
    try:
        return getScriptArgs()[index]
    except Exception:
        return default


def ensure_dir(path):
    """Create a directory, tolerating an existing one (no `exist_ok` in Py2)."""
    if path and not os.path.isdir(path):
        try:
            os.makedirs(path)
        except OSError:
            # Race: another thread created it between isdir and makedirs.
            if not os.path.isdir(path):
                raise


def function_info(func):
    entry = func.getEntryPoint()
    return {
        "name": func.getName(),
        "address": str(entry),
        "size": func.getBody().getNumAddresses(),
        "is_external": func.isExternal(),
        "is_thunk": func.isThunk(),
        "calling_convention": func.getCallingConventionName(),
    }


def exported_symbols():
    """Return {name, address} for exported entry-point symbols."""
    out = []
    symbols = currentProgram.getSymbolTable()
    it = symbols.getExternalEntryPointIterator()
    while it.hasNext():
        addr = it.next()
        symbol = symbols.getPrimarySymbol(addr)
        out.append({
            "name": symbol.getName() if symbol is not None else None,
            "address": str(addr),
        })
        if len(out) >= MAX_EXPORTS:
            break
    return out


def main():
    out_path = get_argument(0)
    if not out_path:
        raise RuntimeError("usage: ctforge_export.py <output_json> [schema_version]")

    schema_version_raw = get_argument(1, str(SCHEMA_VERSION_DEFAULT))
    schema_version = int(schema_version_raw)

    # `currentProgram` and `getFunctionManager` are provided by Ghidra's script API.
    program = currentProgram
    function_manager = program.getFunctionManager()

    functions = []
    it = function_manager.getFunctions(True)
    while it.hasNext():
        functions.append(function_info(it.next()))
        if len(functions) >= MAX_FUNCTIONS:
            break

    payload = {
        "schema_version": schema_version,
        "program_name": program.getName(),
        "image_base": str(program.getImageBase()),
        "language": str(program.getLanguageID()),
        "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
        "functions": functions,
        "exports": exported_symbols(),
    }

    ensure_dir(os.path.dirname(os.path.abspath(out_path)))
    handle = open(out_path, "w")
    try:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    finally:
        handle.close()

    print("ctforge_export: wrote %d functions to %s" % (len(functions), out_path))


main()
