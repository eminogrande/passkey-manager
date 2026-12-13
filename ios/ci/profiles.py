"""Check decoded App Store profiles before building an internal-only archive."""
import json
import os
import re
import plistlib
import sys
import uuid
from datetime import datetime, timezone
from http.client import HTTPSConnection
from pathlib import Path


def associated(directory, domain, app_id, ent):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain) > 253 or not re.fullmatch(rf"({label}\.)+[a-z]{{2,63}}", domain):
        raise ValueError("Use a dedicated lowercase DNS hostname for PM_UNLOCK_DOMAIN")
    key = "com.apple.developer.associated-domains"
    allowed = ent.get(key, [])
    service = "webcredentials:" + domain
    if ent["application-identifier"] != app_id or not (
        allowed == "*" or isinstance(allowed, list) and ("*" in allowed or service in allowed)
    ):
        raise ValueError("Check the app ID prefix and Associated Domains profile")
    # No redirects, credential headers, or private files sent to the website.
    connection = HTTPSConnection(domain, timeout=15)
    try:
        connection.request("GET", "/.well-known/apple-app-site-association")
        response = connection.getresponse()
        data = response.read(131073)
        if (response.status != 200 or response.headers.get_content_type() != "application/json"
                or len(data) > 131072 or json.loads(data)["webcredentials"]["apps"] != [app_id]):
            raise ValueError("Serve the generated apple-app-site-association on the dedicated domain")
    finally:
        connection.close()
    template = Path(__file__).resolve().parents[1] / "Shared/PasskeyManager.entitlements"
    settings = plistlib.loads(template.read_bytes())
    settings[key] = [service]
    (directory / "App.entitlements").write_bytes(plistlib.dumps(settings))


def prepare(directory, team, base, domain=""):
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
        if target == "app" and domain:
            associated(directory, domain, team + "." + base, ent)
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
    prepare(Path(sys.argv[1]), os.environ["PM_TEAM"], os.environ["PM_BUNDLE"], os.getenv("PM_UNLOCK_DOMAIN", ""))
