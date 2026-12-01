"""
FHIR Security Mixin

Provides authentication testing, credential brute forcing, and security analysis.
"""

import time
import base64
from typing import Optional


from oida.protocols.fhir.helpers import fhirclient, patient, validate_credential_path


def basic_auth_header(username: str, password: str) -> str:
    """Authorization header value for HTTP Basic, credentials encoded as UTF-8.

    ``requests.auth.HTTPBasicAuth`` encodes latin-1 (non-latin-1 characters
    raise UnicodeEncodeError), while RFC 7617 section 2.1 lets servers
    advertise charset="UTF-8" and modern stacks decode UTF-8.
    """
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


class SecurityMixin:
    """Mixin providing FHIR security testing operations."""

    def _test_authentication(self):
        """Test authentication mechanisms"""
        self.logger.display("Testing authentication mechanisms...")

        auth_results = {
            "anonymous_access": False,
            "invalid_token_rejected": True,
        }

        # Test anonymous access
        try:
            anon_settings = {
                "app_id": "oida_anon_test",
                "api_base": self._get_base_url(),
            }
            anon_client = fhirclient.FHIRClient(settings=anon_settings)
            self._apply_session_config(anon_client)

            search = patient.Patient.where(struct={"_count": "1"})
            results = search.perform_resources(anon_client.server)

            if results:
                auth_results["anonymous_access"] = True
                self.logger.security_finding(
                    "Anonymous access",
                    detail="Anonymous access allowed - returned patient data",
                )
                self.results["data"].setdefault("security_findings", []).append(
                    {
                        "operation": "Auth Test",
                        "issue": "Anonymous Access Allowed",
                        "description": "Server allows unauthenticated access to patient data",
                    }
                )
            else:
                self.logger.success("  Anonymous access properly restricted")

        except Exception as e:
            error_str = str(e).lower()
            if "401" in error_str or "403" in error_str or "unauthorized" in error_str:
                self.logger.success("  Anonymous access properly denied (401/403)")
            else:
                # Not a clean auth rejection - the probe itself failed, so the
                # result is inconclusive, not "properly restricted".
                auth_results["anonymous_access"] = "unknown"
                self.logger.warning(f"  Anonymous access test inconclusive (probe error): {e}")

        # Test invalid token
        try:
            bad_settings = {
                "app_id": "oida_bad_token_test",
                "api_base": self._get_base_url(),
                "access_token": "invalid_token_12345",
            }
            bad_client = fhirclient.FHIRClient(settings=bad_settings)
            self._apply_session_config(bad_client)

            search = patient.Patient.where(struct={"_count": "1"})
            results = search.perform_resources(bad_client.server)

            if results:
                auth_results["invalid_token_rejected"] = False
                self.logger.security_finding(
                    "No authentication",
                    detail="Invalid bearer token accepted by server",
                )
                self.results["data"].setdefault("security_findings", []).append(
                    {
                        "operation": "Auth Test",
                        "issue": "Invalid Token Accepted",
                        "description": "Server accepted invalid bearer token",
                    }
                )
            else:
                self.logger.success("  Invalid token properly rejected")

        except Exception as e:
            error_str = str(e).lower()
            if "401" in error_str or "403" in error_str or "unauthorized" in error_str:
                self.logger.success("  Invalid token properly rejected (401/403)")
            else:
                # Probe failed on something other than a clean auth rejection -
                # inconclusive, not "properly rejected".
                auth_results["invalid_token_rejected"] = "unknown"
                self.logger.warning(f"  Invalid token test inconclusive (probe error): {e}")

        self.results["data"]["auth_test"] = auth_results

    def _test_cross_patient_access(self):
        """Test cross-patient data access controls"""
        self.logger.display("Testing cross-patient access controls...")

        if not getattr(self.args, "patient_id", None):
            self.logger.warning("  --patient-id required for cross-patient testing")
            return

        self.logger.display("  Cross-patient access test requires manual verification")
        self.logger.display("  Compare accessible patients vs. token scope")

    def _test_scope_bypass(self):
        """Test scope enforcement"""
        self.logger.display("Testing scope enforcement...")

        server_info = self.results.get("data", {}).get("server_info", {})
        security = server_info.get("security", {})

        if "SMART" in str(security.get("security_services", [])):
            self.logger.display("  SMART on FHIR detected - scope enforcement should be active")
            self.logger.display("  Test by accessing resources outside token scope")
        else:
            self.logger.security_finding(
                "Insecure configuration",
                detail="No SMART/OAuth detected - scope may not be enforced",
            )

    def _tls_requests_session(self):
        """Build a requests.Session honoring the full TLS config.

        The raw brute-force / OAuth2 probes previously used bare requests calls
        that honored only --tls-insecure, so against a private/enterprise-CA or
        mTLS FHIR server every request raised SSLError, no credential was ever
        tested, and the run reported "0 valid" as an authoritative negative.
        This mirrors _apply_session_config's cert/verify precedence.
        """
        import requests
        from oida.protocols.fhir.helpers import validate_credential_path

        session = requests.Session()
        tls_cert = getattr(self.args, "tls_cert", None)
        tls_key = getattr(self.args, "tls_key", None)
        if tls_cert:
            cert_path = validate_credential_path(tls_cert)
            session.cert = (cert_path, validate_credential_path(tls_key)) if tls_key else cert_path
        if getattr(self.args, "tls_insecure", False):
            session.verify = False
        else:
            tls_ca = getattr(self.args, "tls_ca", None)
            if tls_ca:
                session.verify = validate_credential_path(tls_ca)
        return session

    def _brute_force_credentials(self):
        """Brute force HTTP Basic Auth or OAuth2 credentials"""
        if not self.require_confirm(
            "--brute",
            detail="--brute / --default-creds runs OAuth2/Basic credential brute-force "
            "(56+ token-endpoint requests per host) - requires --confirm",
        ):
            return
        import requests

        session = self._tls_requests_session()

        brute_method = getattr(self.args, "brute_method", "basic")
        self.logger.display(f"Starting credential brute force ({brute_method} auth)...")

        usernames, passwords = self._load_credentials()

        if not usernames or not passwords:
            self.logger.fail("No credentials to test")
            return

        base_url = self._get_base_url()
        test_url = f"{base_url}/Patient?_count=1"
        delay = getattr(self.args, "brute_rate", 0.5)
        continue_on_success = getattr(self.args, "continue_on_success", False)

        # Baseline: if the endpoint serves data WITHOUT authentication, every
        # credential pair below would return 200 and be falsely reported as
        # valid. Detect that first and skip the brute force - it's an
        # anonymous-access finding, not a credentials finding.
        try:
            baseline = session.get(test_url, timeout=10)
            if baseline.status_code == 200:
                self.logger.warning(
                    "  Endpoint returns 200 without authentication - skipping brute force "
                    "(every credential would false-positive). This is anonymous access."
                )
                self.logger.security_finding(
                    "Anonymous access",
                    detail="Endpoint serves data without authentication (brute force skipped)",
                )
                self.results["data"]["brute_force"] = {
                    "skipped": "endpoint allows unauthenticated access"
                }
                return
        except requests.exceptions.SSLError as e:
            # A TLS failure means every subsequent credential attempt will fail
            # identically -> a "0 valid" result that is not an authoritative
            # negative. Surface it loudly instead of a silent debug log.
            self.logger.warning(
                "  TLS handshake to the FHIR server failed: %s. Supply --tls-ca "
                "(private CA), --tls-cert/--tls-key (mTLS), or --tls-insecure. "
                "Brute-force results would be meaningless; skipping.",
                e,
            )
            self.results["data"]["brute_force"] = {"skipped": f"TLS error: {e}"}
            return
        except requests.RequestException as e:
            self.logger.debug(f"  Baseline anonymous check failed, proceeding: {e}")

        valid_creds = []
        tested = 0
        not_tested = 0
        total = len(usernames) * len(passwords)

        self.logger.display(
            f"Testing {total} pairs ({len(usernames)} users x {len(passwords)} passwords)..."
        )

        for username in usernames:
            for password in passwords:
                try:
                    if brute_method in ("basic", "both"):
                        response = session.get(
                            test_url,
                            headers={"Authorization": basic_auth_header(username, password)},
                            timeout=10,
                        )
                        tested += 1

                        if response.status_code == 200:
                            self.logger.security_finding(
                                "Default credentials",
                                detail=f"Valid Basic Auth: {username}:{password}",
                            )
                            valid_creds.append(
                                {
                                    "username": username,
                                    "password": password,
                                    "method": "basic",
                                }
                            )

                            if not continue_on_success:
                                break
                        elif response.status_code in (401, 403):
                            self.logger.display(f"Failed: {username}:{password}")
                        else:
                            self.logger.debug(
                                f"Unexpected status {response.status_code} for {username}"
                            )

                    if brute_method in ("oauth2", "both") and (
                        continue_on_success or not valid_creds
                    ):
                        if brute_method == "oauth2":
                            tested += 1
                        oauth_result = self._test_oauth2_credentials(username, password, session)
                        if oauth_result:
                            valid_creds.append(
                                {
                                    "username": username,
                                    "password": password,
                                    "method": "oauth2",
                                    "token": oauth_result,
                                }
                            )
                            if not continue_on_success:
                                break

                except requests.exceptions.RequestException as e:
                    # Transport failure: the credential never reached the server,
                    # so it is NOT counted as tested.
                    not_tested += 1
                    self.logger.debug(f"Not tested ({type(e).__name__}): {e}")
                except Exception as e:
                    # One bad wordlist entry must not abort the whole run.
                    not_tested += 1
                    self.logger.debug(f"Skipped entry after error: {e}")

                if delay > 0:
                    time.sleep(delay)

            if not continue_on_success and valid_creds:
                break

        self.logger.display(f"Tested {tested} credentials, found {len(valid_creds)} valid")
        if not_tested:
            self.logger.warning(
                f"{not_tested} credential attempt(s) not tested (connection error or "
                "unsendable entry); a 0-valid result is not authoritative"
            )

        if valid_creds:
            self.results["data"].setdefault("security_findings", []).append(
                {
                    "issue": "Valid Credentials Found",
                    "description": f"Found {len(valid_creds)} valid credential(s)",
                }
            )

        self.results["data"]["brute_force"] = {
            "tested": tested,
            "not_tested": not_tested,
            "valid": valid_creds,
        }

    def _load_credentials(self) -> tuple:
        """Load usernames and passwords from args or files"""
        from oida.utils.default_credentials import parse_credential_input
        from oida.utils.login_scanner import format_wordlist_source
        from oida.utils.wordlist import read_wordlist_lines

        usernames = []
        passwords = []

        # Check --user-file
        user_file = getattr(self.args, "user_file", None)
        if user_file:
            try:
                user_file = validate_credential_path(user_file)
                usernames = read_wordlist_lines(user_file)
                self.logger.display(
                    f"Loaded {len(usernames)} usernames from {format_wordlist_source(user_file)}"
                )
            except ValueError as e:
                self.logger.fail(str(e))
            except Exception as e:
                self.logger.debug("load credentials failed: %s", e)
                self.logger.fail(f"Failed to load user file: {e}")

        # Check --pass-file
        pass_file = getattr(self.args, "pass_file", None)
        if pass_file:
            try:
                pass_file = validate_credential_path(pass_file)
                passwords = read_wordlist_lines(pass_file)
                self.logger.display(
                    f"Loaded {len(passwords)} passwords from {format_wordlist_source(pass_file)}"
                )
            except ValueError as e:
                self.logger.fail(str(e))
            except Exception as e:
                self.logger.debug("load credentials failed: %s", e)
                self.logger.fail(f"Failed to load password file: {e}")

        # Check -u/--username (can be single value or file)
        username_arg = getattr(self.args, "username", None)
        if username_arg and not usernames:
            parsed, _ = parse_credential_input(username_arg)
            usernames = parsed

        # Check -P/--password (can be single value or file)
        password_arg = getattr(self.args, "password", None)
        if password_arg and not passwords:
            parsed, _ = parse_credential_input(password_arg)
            passwords = parsed

        # Check --wordlist (user:pass format)
        wordlist = getattr(self.args, "wordlist", None)
        if wordlist and not (usernames and passwords):
            try:
                wordlist = validate_credential_path(wordlist)
                for line in read_wordlist_lines(wordlist):
                    if ":" in line:
                        u, p = line.split(":", 1)
                        if u not in usernames:
                            usernames.append(u)
                        if p not in passwords:
                            passwords.append(p)
                # Use basename only - full wordlist path can leak
                # engagement context (client name, operator filesystem).
                from oida.utils.login_scanner import format_wordlist_source

                self.logger.display(
                    f"Loaded credentials from wordlist: {format_wordlist_source(wordlist)}"
                )
            except ValueError as e:
                self.logger.fail(str(e))
            except Exception as e:
                self.logger.debug("load credentials failed: %s", e)
                self.logger.fail(f"Failed to load wordlist: {e}")

        # Check --default-creds (use built-in healthcare defaults)
        if getattr(self.args, "default_creds", False):
            default_users = ["admin", "fhir", "api", "system", "service", "root", "test"]
            default_passes = ["admin", "password", "fhir", "api", "system", "changeme", "test", ""]

            if not usernames:
                usernames = default_users
                self.logger.display(f"Using {len(default_users)} default usernames")
            if not passwords:
                passwords = default_passes
                self.logger.display(f"Using {len(default_passes)} default passwords")

        return usernames, passwords

    def _test_oauth2_credentials(self, username: str, password: str, session=None) -> Optional[str]:
        """Test OAuth2 resource owner password grant.

        Reuses the caller's brute-force session (single connection pool) instead
        of building a fresh, never-closed requests.Session per credential pair -
        which leaked one pooled session/socket set per attempt across a wordlist.
        Falls back to a throwaway session for standalone callers.
        """
        server_info = self.results.get("data", {}).get("server_info", {})
        security = server_info.get("security", {})
        oauth_endpoints = security.get("oauth_endpoints", {})

        token_url = getattr(self.args, "token_url", None) or oauth_endpoints.get("token")
        if not token_url:
            return None

        # Record the resolved OAuth2 authorize endpoint (operator override via
        # --auth-url, else the SMART oauth-uris value discovered in the
        # CapabilityStatement) so it surfaces in the exported results.
        auth_url = getattr(self.args, "auth_url", None) or oauth_endpoints.get("authorize")
        if auth_url:
            self.results["data"].setdefault("oauth2", {})["authorize_url"] = auth_url

        client_id = getattr(self.args, "client_id", None) or "oida_scanner"
        client_secret = getattr(self.args, "client_secret", None) or ""
        scope = getattr(self.args, "scope", None) or "patient/*.read"

        # Reuse the caller's session; only own (and close) one if called standalone.
        own_session = session is None
        if own_session:
            session = self._tls_requests_session()

        try:
            response = session.post(
                token_url,
                data={
                    "grant_type": "password",
                    "username": username,
                    "password": password,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "scope": scope,
                },
                timeout=10,
            )

            if response.status_code == 200:
                token_data = response.json()
                access_token = token_data.get("access_token")
                if access_token:
                    self.logger.security_finding(
                        "Default credentials",
                        detail=f"Valid OAuth2: {username}:{password}",
                    )
                    return access_token

        except Exception as e:
            self.logger.debug(f"OAuth2 test failed for {username}: {e}")
        finally:
            if own_session:
                session.close()

        return None

    def _analyze_security(self):
        """Analyze overall security posture"""
        findings = self.results["data"].get("security_findings", [])

        # Check for TLS
        if not self.results["data"].get("tls_enabled", True):
            findings.append(
                {
                    "issue": "No TLS/HTTPS",
                    "description": "Connection is not encrypted",
                }
            )

        # Check security configuration
        server_info = self.results.get("data", {}).get("server_info", {})
        security = server_info.get("security", {})

        if not security.get("security_services"):
            findings.append(
                {
                    "issue": "No Security Services Configured",
                    "description": "CapabilityStatement shows no security services",
                }
            )

        # CORS check
        if security.get("cors_enabled"):
            findings.append(
                {
                    "issue": "CORS Enabled",
                    "description": "Cross-origin requests allowed - verify origins are restricted",
                }
            )

        # Add certificate findings recorded during the TLS certificate probe.
        # Use only that snapshot (captured in _check_tls_certificate); iterating
        # the whole logger.findings accumulator would duplicate and mislabel
        # every other finding (anonymous access, default creds, ...) as
        # CERTIFICATE.
        for finding in getattr(self, "_cert_findings", []):
            findings.append(
                {
                    "issue": finding.get("title", ""),
                    "description": finding.get("detail", ""),
                }
            )

        self.results["data"]["security_findings"] = findings

        # Display findings
        if findings:
            self.logger.display("\nSecurity Findings:")
            for finding in findings:
                issue = finding.get("issue", "Unknown")
                desc = finding.get("description", "")
                self.logger.display(f"  {issue}: {desc}")
