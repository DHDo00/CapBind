"""Optional rebuild of the small, self-contained JVM fixtures in a temporary tree."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from .bundles import DATA, ROOT, fixture_sources, load, require


def class_hash(directory):
    value = hashlib.sha256()
    for path in sorted(directory.glob("*.class")):
        value.update(path.name.encode())
        value.update(path.read_bytes())
    return value.hexdigest()


def verify_java():
    for program in ("java", "javac"):
        require(shutil.which(program), f"{program} is required for --java")
    env = {k: v for k, v in os.environ.items()
           if k not in {"CLASSPATH", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}}
    with tempfile.TemporaryDirectory(prefix="capbind-java-") as temp:
        for group in ("B", "O", "U", "readset"):
            build = Path(temp) / group
            build.mkdir()
            if group == "readset":
                paths = [ROOT / "java" / "readset" / "Reference.java"]
                args = ["Reference"]
                ref = DATA / "readset" / "reference.tsv"
            else:
                paths = fixture_sources(group)
                args = ["Main", group]
                ref = DATA / "fixtures" / (group + ".json")
            subprocess.run(["javac", "-encoding", "UTF-8", "-d", str(build), *map(str, paths)],
                           cwd=build, env=env, timeout=60, check=True)
            result = subprocess.run(["java", "-cp", str(build), *args], stdout=subprocess.PIPE,
                                    cwd=build, env=env, timeout=60, check=True)
            require(result.stdout == ref.read_bytes(), f"Java output differs for {group}")
            message = f"Java {group}: reference bytes match"
            if group != "readset":
                meta = load(DATA / "fixtures" / (group + "_registration.json"))
                same = class_hash(build) == meta["correspondence"]["artifact_sha256"]
                message += ", class digest matches" if same else ", class digest differs (compiler dependent)"
            print(message)
