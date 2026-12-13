"""No device or Apple account. Check both profiles and the exact signed claims."""
import datetime
from pathlib import Path
import plistlib
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ios/ci"))
from usb import AUTOFILL, GROUP, TEAM, prepare

base = "app.eminogrande.passkeymanager"
team = "ABCDE12345"
device = "00001234-ABCDEF0123456789"


def test(folder):
    folder.joinpath("leaf.der").write_bytes(b"fixture")
    for target, suffix in (("app", ""), ("provider", ".provider")):
        appid = team + "." + base + suffix
        ent = {TEAM: team, AUTOFILL: True, GROUP: ["group." + base, "group.extra"],
               "get-task-allow": False, "application-identifier": appid, "extra": "not requested"}
        profile = dict(Platform=["iOS"], TeamIdentifier=[team], ProvisionedDevices=[device],
                       ExpirationDate=datetime.datetime(2099, 1, 1), DeveloperCertificates=[b"fixture"],
                       Entitlements=ent)
        path = folder / (target + ".plist")
        path.write_bytes(plistlib.dumps(profile))
    prepare(folder, device, base)
    for target in ("app", "provider"):
        signed = plistlib.loads((folder / (target + ".entitlements")).read_bytes())
        assert signed[GROUP] == ["group." + base] and "extra" not in signed and signed[AUTOFILL]
    for bad in [dict(TeamIdentifier=["XYZ"]), dict(DeveloperCertificates=[b"wrong"]),
                dict(ProvisionedDevices=[]), dict(ProvisionedDevices=[device, "other"]),
                dict(ProvisionedDevices=["other"]), dict(ExpirationDate=datetime.datetime(2000, 1, 1)),
                *[dict(Entitlements={**ent, k: v}) for k, v in [(AUTOFILL, False), (GROUP, ["group.extra"]),
                    ("get-task-allow", True), ("application-identifier", team + "." + base)]]]:
        path.write_bytes(plistlib.dumps({**profile, **bad}))
        try:
            prepare(folder, device, base)
        except ValueError:
            continue
        raise AssertionError("invalid profile accepted")
    path.write_bytes(plistlib.dumps(profile))
    print("PASS USB profile validation, entitlement minimization and mismatched profile rejection")


with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    test(folder)
    if len(sys.argv) == 2:
        # Isolated, disposable Apple runner. Ad hoc codesign tests the Mach-O
        # packaging only. These fixture claims cannot install on an iPhone.
        import subprocess
        app = Path(sys.argv[1])
        for target, bundle in (("provider", app / "PlugIns/PasskeyProvider.appex"), ("app", app)):
            subprocess.run(["codesign", "--force", "--sign", "-", "--timestamp=none",
                            "--generate-entitlement-der", "--entitlements",
                            str(folder / (target + ".entitlements")), str(bundle)], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
