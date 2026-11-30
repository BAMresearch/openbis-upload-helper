import json
import sys
from time import perf_counter

from pybis import Openbis

from openbis_upload_helper.client.openbis import (
    CollectionOption,
    get_collection_label,
    openbis_error_message,
    validate_server_url,
)
from openbis_upload_helper.parsers.registry import list_parsers
from openbis_upload_helper.timing import log_timing


class MetadataSession:
    def __init__(self) -> None:
        self.openbis: Openbis | None = None

    def _require_openbis(self) -> Openbis:
        if self.openbis is None:
            raise RuntimeError("Not authenticated.")

        return self.openbis

    def login(self, payload: dict) -> dict:
        server_url = payload["server_url"]
        username = payload.get("username", "")
        password = payload.get("password", "")
        personal_access_token = payload.get("personal_access_token", "")

        try:
            validate_server_url(server_url)

            started = perf_counter()
            openbis = Openbis(server_url)

            log_timing(
                "metadata_login_openbis_client_ms="
                f"{(perf_counter() - started) * 1000:.0f}"
            )

            spaces: list[str] = []

            if personal_access_token:
                started = perf_counter()

                openbis.set_token(personal_access_token, save_token=False)

                log_timing(
                    "metadata_login_set_token_ms="
                    f"{(perf_counter() - started) * 1000:.0f}"
                )

                started = perf_counter()
                raw_spaces = openbis.get_spaces()

                log_timing(
                    "metadata_login_pat_validation_ms="
                    f"{(perf_counter() - started) * 1000:.0f}"
                )

                spaces = sorted((space.code for space in raw_spaces), key=str.casefold)

            else:
                if not username or not password:
                    return {
                        "success": False,
                        "error": ("Username and password are required."),
                    }

                started = perf_counter()

                openbis.login(username, password, save_token=False)

                log_timing(
                    "metadata_login_authentication_ms="
                    f"{(perf_counter() - started) * 1000:.0f}"
                )

            self.openbis = openbis

            return {
                "success": True,
                "username": username or None,
                "token": openbis.token,
                "spaces": spaces,
            }

        except Exception as exc:
            if personal_access_token:
                fallback = "The personal access token is invalid or has expired."
            else:
                fallback = "Invalid username or password."

            return {
                "success": False,
                "error": openbis_error_message(
                    exc,
                    fallback=fallback,
                ),
            }

    def spaces(self) -> dict:
        try:
            openbis = self._require_openbis()

            started = perf_counter()
            raw_spaces = openbis.get_spaces()

            log_timing(
                "metadata_request=spaces "
                "openbis_request_ms="
                f"{(perf_counter() - started) * 1000:.0f}"
            )

            spaces = sorted(
                (space.code for space in raw_spaces),
                key=str.casefold,
            )

            return {
                "success": True,
                "spaces": spaces,
            }

        except Exception as exc:
            return {
                "success": False,
                "spaces": [],
                "error": openbis_error_message(
                    exc,
                    fallback=("Could not retrieve spaces from openBIS."),
                ),
            }

    def projects(self, payload: dict) -> dict:
        try:
            openbis = self._require_openbis()

            started = perf_counter()

            raw_projects = openbis.get_projects(
                space=payload["space"],
            )

            log_timing(
                "metadata_request=projects "
                "openbis_request_ms="
                f"{(perf_counter() - started) * 1000:.0f}"
            )

            projects = sorted(
                (project.code for project in raw_projects),
                key=str.casefold,
            )

            return {
                "success": True,
                "projects": projects,
            }

        except Exception as exc:
            return {
                "success": False,
                "projects": [],
                "error": openbis_error_message(
                    exc,
                    fallback=("Could not retrieve projects from openBIS."),
                ),
            }

    def collections(self, payload: dict) -> dict:
        try:
            openbis = self._require_openbis()

            started = perf_counter()

            raw_collections = openbis.get_collections(
                space=payload["space"],
                project=payload["project"],
                props=["$name"],
            )

            log_timing(
                "metadata_request=collections "
                "openbis_request_ms="
                f"{(perf_counter() - started) * 1000:.0f}"
            )

            collections = [
                CollectionOption(
                    code=collection.code,
                    label=get_collection_label(
                        collection,
                    ),
                )
                for collection in raw_collections
            ]

            collections.sort(key=lambda collection: collection.label.casefold())

            return {
                "success": True,
                "collections": [collection.model_dump() for collection in collections],
            }

        except Exception as exc:
            return {
                "success": False,
                "collections": [],
                "error": openbis_error_message(
                    exc,
                    fallback=("Could not retrieve collections from openBIS."),
                ),
            }

    def parsers(self) -> dict:
        return list_parsers().model_dump()

    def dispatch(self, command: str, payload: dict) -> dict:
        if command == "login":
            return self.login(payload)

        if command == "spaces":
            return self.spaces()

        if command == "projects":
            return self.projects(payload)

        if command == "collections":
            return self.collections(payload)

        if command == "parsers":
            return self.parsers()

        return {
            "success": False,
            "error": f"Unknown metadata command: {command}",
        }


def run_metadata_server() -> None:
    session = MetadataSession()

    for line in sys.stdin:
        line = line.strip()

        if not line:
            continue

        try:
            request = json.loads(line)

            command = request["command"]
            payload = request.get("payload", {})

            result = session.dispatch(command, payload)

            response = {
                "id": request.get("id"),
                "result": result,
            }

        except Exception as exc:
            response = {
                "id": None,
                "result": {
                    "success": False,
                    "error": str(exc),
                },
            }

        print(json.dumps(response), flush=True)
