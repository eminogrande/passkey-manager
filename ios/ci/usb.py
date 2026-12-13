"""Check the two Apple ad hoc profiles and emit only this app's entitlements."""
import datetime
import hashlib
import os
from pathlib import Path
import plistlib
import re
import sys

TEAM = "com.apple.developer.team-identifier"
GROUP = "com.apple.security.application-groups"
AUTOFILL = "com.apple.developer.authentication-services.autofill-credential-provider"


def prepare(folder, udid, base):
    cert = (folder / "leaf.der").read_bytes()
    seen_team = None
    for target, bundle in [("app", base), ("provider", base + ".provider")]:
        profile = plistlib.loads((folder / (target + ".plist")).read_bytes())
        ent = profile["Entitlements"]
        team = ent[TEAM]
        devices = profile.get("ProvisionedDevices", [])
        if not (
            re.fullmatch(r"[A-Z0-9]{10}", team)
            and profile["TeamIdentifier"] == [team]
            and seen_team in (None, team)
            and "iOS" in profile["Platform"]
            and len(devices) == 1 and devices[0].lower() == udid.lower()
            and cert and profile["DeveloperCertificates"] == [cert]
            and not profile.get("ProvisionsAllDevices")
            and profile["ExpirationDate"] > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            and ent["application-identifier"] == team + "." + bundle
            and ent.get("get-task-allow") is False
            and ent[AUTOFILL] is True and "group." + base in ent[GROUP]
        ):
            raise ValueError("Check the device, certificate, expiry, App Group and AutoFill on the " + target + " profile")
        seen_team = team
        minimal = {TEAM: team, "application-identifier": team + "." + bundle,
                   "get-task-allow": False, AUTOFILL: True, GROUP: ["group." + base]}
        (folder / (target + ".entitlements")).write_bytes(plistlib.dumps(minimal))
    # codesign uses a certificate SHA-1 fingerprint as its identity selector.
    return hashlib.sha1(cert).hexdigest().upper()


if __name__ == "__main__":
    print(prepare(Path(sys.argv[1]), os.environ["PM_UDID"], os.environ["PM_BUNDLE"]))
