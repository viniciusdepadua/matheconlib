import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text()
modules = (r"(?:(?:DocGen4|SQLite|MD4Lean|BibtexQuery|UnicodeBasic|leansqlite|"
           r"libunicodeclib|Main)(?:[./:]|\s|$)|(?:doc-gen4|«doc-gen4»):exe(?:\s|$))")
compiled = re.findall(r"^.*\bBuilt\s+" + modules + r".*$", text, re.MULTILINE)
if compiled:
    print("Documentation tools were rebuilt:\n" + "\n".join(compiled))
    sys.exit(1)
print("No DOC_TOOLS modules compiled in fixture build.")
