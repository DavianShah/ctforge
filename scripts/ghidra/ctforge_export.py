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
# Compatible with Ghidra 11.x (Jython / PyGhidra-style flat API).

# @category CTFORGE
# @runtime PyGhidra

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

    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "w") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")

    print("ctforge_export: wrote %d functions to %s" % (len(functions), out_path))


main()
