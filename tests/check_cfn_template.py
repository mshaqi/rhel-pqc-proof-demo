"""Static check of aws/pqc-lab.yaml: every !Ref/!GetAtt resolves, every parameter is used,
DependsOn targets exist, the user-data scripts are valid bash, every instance tags its disks."""
import os, re, subprocess, sys, tempfile
import yaml

class L(yaml.SafeLoader): pass
def tag(l, s, n):
    if isinstance(n, yaml.ScalarNode): return {s: l.construct_scalar(n)}
    if isinstance(n, yaml.SequenceNode): return {s: l.construct_sequence(n, deep=True)}
    return {s: l.construct_mapping(n, deep=True)}
for t in ["!Ref", "!GetAtt", "!Select", "!GetAZs", "!Sub", "!Base64"]:
    L.add_constructor(t, lambda l, n, t=t: tag(l, t, n))
p = os.path.join(os.path.dirname(__file__), "..", "aws", "pqc-lab.yaml")
d = yaml.load(open(p), Loader=L)
names = set(d["Resources"]) | set(d["Parameters"]) | {"AWS::Region"}
txt = str(d)
refs = re.findall(r"'!Ref': '([^']+)'", txt) + [g.split(".")[0] for g in re.findall(r"'!GetAtt': '([^']+)'", txt)]
errs = ["unresolved ref " + r for r in refs if r not in names]
errs += ["unused parameter " + k for k in d["Parameters"] if k not in refs]
for r, v in d["Resources"].items():
    deps = v.get("DependsOn", [])
    for dep in ([deps] if isinstance(deps, str) else deps):
        if dep not in d["Resources"]: errs.append("%s DependsOn missing %s" % (r, dep))
    if v["Type"] == "AWS::EC2::Instance":
        pr = v["Properties"]
        if not pr.get("PropagateTagsToVolumeOnCreation"): errs.append(r + " does not tag its disks")
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f: f.write(pr["UserData"]["Fn::Base64"])
        if subprocess.call(["bash", "-n", f.name]) != 0: errs.append(r + " user-data is not valid bash")
        os.unlink(f.name)
print("CFN TEMPLATE OK (%d resources, %d references)" % (len(d["Resources"]), len(refs)) if not errs else "CFN TEMPLATE ERRORS: " + "; ".join(errs))
sys.exit(1 if errs else 0)
