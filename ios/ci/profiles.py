"""Check decoded App Store profiles before building an internal-only archive."""
import os
import plistlib
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path


def prepare(directory, team, base):
    profiles = {}
    certificates = None
    for target, bundle in (("app", base), ("provider", base + ".provider")):
        profile = plistlib.loads((directory / (target + ".plist")).read_bytes())
        ent = profile["Entitlements"]
        if not (
            team in profile["TeamIdentifier"]
            and ent["com.apple.developer.team-identifier"] == team
            and ent["application-identifier"].split(".", 1)[-1] == bundle
            and ent["com.apple.developer.authentication-services.autofill-credential-provider"] is True
            and "group." + base in ent["com.apple.security.application-groups"]
            and ent.get("get-task-allow") is False
            and "ProvisionedDevices" not in profile
            and not profile.get("ProvisionsAllDevices")
            and profile["ExpirationDate"].replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
        ):
            raise ValueError(f"Check {target} signing team, ID, capabilities, distribution and expiry")
        certs = set(profile["DeveloperCertificates"])
        certificates = certs if certificates is None else certificates & certs
        profiles[bundle] = str(uuid.UUID(profile["UUID"])).upper()
    if not certificates:
        raise ValueError("Both profiles need the same Apple Distribution certificate")
    export = dict(
        method="app-store-connect", destination="upload", signingStyle="manual",
        teamID=team, signingCertificate="Apple Distribution", provisioningProfiles=profiles,
        manageAppVersionAndBuildNumber=False, testFlightInternalTestingOnly=True,
        uploadSymbols=True,
    )
    (directory / "Export.plist").write_bytes(plistlib.dumps(export))


if __name__ == "__main__":
    prepare(Path(sys.argv[1]), os.environ["PM_TEAM"], os.environ["PM_BUNDLE"])
