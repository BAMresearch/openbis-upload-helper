# Parser installation

openBIS Upload Helper discovers parser plugins through the Python entry-point
group `bam.parsers`.

The core Python package and the parser implementations are installed
separately. This allows Python developers to use only the parsers they need,
while official desktop releases continue to contain the complete supported
parser set.

## Official desktop application

The Windows, Linux and macOS packages published through GitHub Releases contain
the complete supported parser set.

Desktop users do not need to install Python or parser packages separately.

The parser set is fixed when the desktop application is built. Installing
additional Python packages on the user's system does not add parsers to an
already packaged desktop application.

## Minimal Python environment

Install the core application without parser implementations:

```bash
uv sync --locked
```

Verify the discovered parser set:

```bash
uv run openbis-upload-helper parsers
```

A minimal installation should return an empty parser list:

```json
{"success":true,"parsers":[],"error":null}
```

The application can start without parser plugins, but scientific files cannot
be processed until a compatible parser is installed.

## Complete supported parser set

Install all parser packages currently supported by the project:

```bash
uv sync --locked --extra parsers
```

Verify their discovery:

```bash
uv run openbis-upload-helper parsers
```

The `parsers` extra is also used by the desktop build, parser-documentation and
sidecar CI workflows.

For a published Python package, the equivalent installation is:

```bash
pip install "openbis-upload-helper[parsers]"
```

## Installing one parser

To test or develop against only one parser, first create the minimal project
environment:

```bash
uv sync --locked
```

Then install the parser distribution into the same environment:

```bash
uv pip install <parser-distribution>
```

For example:

```bash
uv pip install openbis-parser-example
```

Confirm that the plugin is discoverable:

```bash
uv run openbis-upload-helper parsers
```

The parser package must register at least one entry point under `bam.parsers`.
Installing a Python package that does not register this entry point will not
make it available in the application.

A later exact `uv sync` may remove packages installed manually with
`uv pip install`. Reinstall the individual parser afterwards, or use the
`parsers` extra when the complete supported set is required.

Outside the repository, install the application and selected parser into the
same Python virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
pip install openbis-upload-helper
pip install <parser-distribution>
openbis-upload-helper parsers
```

On Windows, activate the environment with:

```powershell
.venv\Scripts\activate
```

## Adding a parser to desktop releases

Installing a parser locally does not automatically add it to official desktop
releases.

To include a parser in future desktop packages:

1. add its distribution to the `parsers` optional dependency in
   `pyproject.toml`;
2. update `uv.lock`;
3. verify that `openbis-upload-helper parsers` discovers it;
4. build and verify the frozen Python sidecar;
5. generate new desktop packages.

## Security

Parser plugins execute Python code with the permissions of the current user and
process user-selected scientific data.

Only trusted and reviewed parser packages should be installed or included in
official desktop releases.
