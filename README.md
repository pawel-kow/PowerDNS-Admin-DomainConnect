# PowerDNS-Admin

A web interface for PowerDNS with advanced features.

This fork adds [Domain Connect](https://www.domainconnect.org/) support: applying Domain Connect templates to zones, and an editor for testing templates.

#### Sponsors:
[<img src="powerdnsadmin/static/img/logo_entri.svg" width="30%"/>](https://www.entri.com)

[<button>
 <svg aria-hidden="true" height="16" viewBox="0 0 16 16" version="1.1" width="16" data-view-component="true" class="octicon octicon-heart icon-sponsor color-fg-sponsors mr-2">
  <path d="m8 14.25.345.666a.75.75 0 0 1-.69 0l-.008-.004-.018-.01a7.152 7.152 0 0 1-.31-.17 22.055 22.055 0 0 1-3.434-2.414C2.045 10.731 0 8.35 0 5.5 0 2.836 2.086 1 4.25 1 5.797 1 7.153 1.802 8 3.02 8.847 1.802 10.203 1 11.75 1 13.914 1 16 2.836 16 5.5c0 2.85-2.045 5.231-3.885 6.818a22.066 22.066 0 0 1-3.744 2.584l-.018.01-.006.003h-.002ZM4.25 2.5c-1.336 0-2.75 1.164-2.75 3 0 2.15 1.58 4.144 3.365 5.682A20.58 20.58 0 0 0 8 13.393a20.58 20.58 0 0 0 3.135-2.211C12.92 9.644 14.5 7.65 14.5 5.5c0-1.836-1.414-3-2.75-3-1.373 0-2.609.986-3.029 2.456a.749.749 0 0 1-1.442 0C6.859 3.486 5.623 2.5 4.25 2.5Z"></path>
 </svg>
 <span>Sponsor</span>
</button>](https://github.com/sponsors/pawel-kow?o=esb)

### Development status

[![Python tests](https://github.com/PowerDNS-Admin/PowerDNS-Admin/actions/workflows/tests.yml/badge.svg?branch=dev)](https://github.com/PowerDNS-Admin/PowerDNS-Admin/actions/workflows/tests.yml)
[![CodeQL](https://github.com/PowerDNS-Admin/PowerDNS-Admin/actions/workflows/codeql-analysis.yml/badge.svg?branch=dev)](https://github.com/PowerDNS-Admin/PowerDNS-Admin/actions/workflows/codeql-analysis.yml)
[![Docker Image](https://github.com/PowerDNS-Admin/PowerDNS-Admin/actions/workflows/build-and-publish.yml/badge.svg?branch=dev)](https://github.com/PowerDNS-Admin/PowerDNS-Admin/actions/workflows/build-and-publish.yml)

## Features

-   Forward and reverse zone management
-   Zone templating
-   User management with role-based access control
-   Zone-specific access control
-   Activity logging
-   Authentication:
    -   Local users
    -   SAML
    -   LDAP (OpenLDAP / Active Directory)
    -   OAuth (Google / GitHub / Microsoft Entra ID / OpenID)
-   Two-factor authentication (TOTP)
-   PDNS service configuration and statistics monitoring
-   DynDNS 2 protocol support
-   Easy IPv6 PTR record editing
-   API for zone and record management
-   Full IDN/Punycode support

## Compatibility

PowerDNS-Admin is built and tested against the current stable release of
the PowerDNS Authoritative Server, plus recent prior minor releases.
Support for versions older than 5.0 has been dropped entirely, even where
PowerDNS itself continues to backport critical/security fixes to them.
See [`app-support.json`](app-support.json)
for the exact PowerDNS, Python, and browser versions supported by the
current release.

## Running PowerDNS-Admin

The quickest way to run PowerDNS-Admin is with Docker. For instructions on installing PowerDNS-Admin directly on your system, please refer to our [installation documentation](docs/wiki/).

### Docker

We offer two options for running PowerDNS-Admin with Docker.

#### Option 1: From Docker Hub

This option is ideal for getting started quickly. To run the latest stable release from Docker Hub, execute the following command:

```
$ docker run -d \
    -e SECRET_KEY='a-very-secret-key' \
    -e SQLALCHEMY_DATABASE_URI='sqlite:////data/powerdns-admin.db' \
    -v pda-data:/data \
    -p 9191:80 \
    powerdnsadmin/pda-legacy:latest
```

This example explicitly selects SQLite and creates a volume named `pda-data` to persist its database. PowerDNS-Admin does not select a database by default.

**Note on image name:** While the image is named `pda-legacy`, it is the current and actively maintained version. The name is a historical artifact.

#### Option 2: Using Docker Compose

This option is recommended if you need to customize the configuration.

1.  **Update the configuration**

    The included Compose configuration starts MySQL and connects PowerDNS-Admin to it automatically. Before deploying, replace the example database passwords in `docker/docker-compose.yml`. You can find a list of other environment variables in the [`AppSettings.defaults`](powerdnsadmin/lib/settings.py) file.

    Database settings can be passed as a single `SQLALCHEMY_DATABASE_URI` or as separate `DATABASE_DRIVER`, `DATABASE_USER`, `DATABASE_PASSWORD`, `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_NAME`, and `DATABASE_EXTRA_PARAMS` variables. Split variables are percent-encoded automatically, so a password with `@` or `#` does not need a second encoded copy. `DATABASE_EXTRA_PARAMS` carries driver-specific URI flags such as `ssl=true`. To use Docker-style secrets, append `_FILE` to an environment variable with a path to a file containing the secret (e.g., `DATABASE_PASSWORD_FILE=/run/secrets/db_password`).

    Ensure you set the `SECRET_KEY` environment variable to a long, random string. For more information, please see the [Flask configuration documentation](https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY).

2.  **Start the container**

    ```
    # From the root of the project
    $ docker compose -f docker/docker-compose.yml up --build
    ```

You can now access PowerDNS-Admin in your browser at http://localhost:9191.

### Development

#### Install on Mac

1. Create a virtualenv
2. Install all needed dev libraries:

```commandline
brew install mysql-client libxmlsec1 pkg-config node
export PATH="$(brew --prefix mysql-client)/bin:$PATH"
pip install -r requirements-dev.txt
export FLASK_APP=powerdnsadmin/__init__.py
export SQLALCHEMY_DATABASE_URI="sqlite:///$PWD/pdns.db"
corepack enable
YARN_NODE_LINKER=node-modules yarn install --immutable
ln -s ../../node_modules powerdnsadmin/static/node_modules
flask db upgrade
flask assets build
python run.py
```

The database must be configured explicitly; the application no longer falls back to SQLite.

## Screenshots

![dashboard](docs/screenshots/dashboard.png)

## Support

For assistance, please see our [Support Guide](.github/SUPPORT.md) or join our [Discord Server](https://discord.powerdnsadmin.org).

## Security

Please refer to our [Security Policy](SECURITY.md) for information on reporting security vulnerabilities.

## Contributing

We welcome contributions to PowerDNS-Admin. Please see our [Contribution Guide](docs/CONTRIBUTING.md) for more information.

## Code of Conduct

We are committed to providing a welcoming and inclusive environment for everyone. Please review our [Code of Conduct](docs/CODE_OF_CONDUCT.md) for our community standards.

## License

PowerDNS-Admin is released under the MIT License. For more information, please see the [full license](LICENSE).
