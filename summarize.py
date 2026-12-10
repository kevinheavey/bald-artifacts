import re
import sys
from pathlib import Path

job, path = sys.argv[1:]
lines = Path(path).read_text(errors="replace").splitlines()
rows = [line.partition("Z ")[2] for line in lines]
failures = [m[1] for line in rows if (m := re.fullmatch(r"test (.*?) \.\.\. FAILED", line))]
print(f"JOB {job}, {len(lines)} lines")
for prefix in ("Cache hits ", "Cache misses ", "Cache restored from key: bald-", "Cache not found for input keys: bald-"):
    print(next((line[:220] for line in rows if line.startswith(prefix)), "-"))
for line in lines:
    if re.search(r"Finished .ci-test. profile|\btest result: FAILED|##\[error\]|Z error\[|Z error: could not compile|Z error: test failed", line):
        print(line[:240])
counts = [tuple(map(int,m.groups())) for line in rows if (m := re.match(r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored",line))]
print("harnesses",len(counts),"passed/failed/ignored",list(map(sum,zip(*counts))))
for name in failures[:15]:
    print("FAILED",name)
    marker = f"thread '{name}'"
    for i, line in enumerate(rows):
        if marker in line and "panicked" in line:
            print("\n".join(x[:280] for x in rows[i:i+6]))
            break
