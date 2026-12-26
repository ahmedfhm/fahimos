"""Bundle notices of installed runtime distributions and the frozen executable builder."""
import importlib.metadata as md
from pathlib import Path
import sys
import zipfile
from packaging.requirements import Requirement

seen=set()
def notices(name,z):
    dist=md.distribution(name)
    canonical=dist.metadata["Name"]
    if canonical in seen:return
    seen.add(canonical)
    z.writestr(f"{canonical}/version.txt",str(dist.version))
    for f in dist.files or []:
        if any(t in f.name.lower() for t in ("license","licence","copying","notice","copyright")) and f.locate().is_file():
            z.write(f.locate(),str(Path(canonical,*[p for p in f.parts if p not in (".","..")])))
    for dep in dist.requires or []:
        req=Requirement(dep)
        if not req.marker or req.marker.evaluate({"extra":""}):notices(req.name,z)
with zipfile.ZipFile(sys.argv[1],"w",zipfile.ZIP_DEFLATED) as z:
    for name in ("textual","reportlab","cryptography","pyinstaller","sqlite3"):
        if name!="sqlite3":notices(name,z)
    for path in (Path("/usr/share/doc/python3.12/copyright"),Path("/usr/share/doc/libsqlite3-0/copyright")):
        if path.exists():z.write(path,path.parent.name+"/COPYRIGHT")
