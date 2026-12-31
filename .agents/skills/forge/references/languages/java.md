# Java project checks

Inspect Maven/Gradle wrapper, build files, toolchain, dependency locks/catalogs, and CI.

Forge helper behavior:
- Maven (`pom.xml`, `mvnw`, `mvnw.cmd`): Quick runs `-B -q compile`; Standard/Full/Critical run `-B verify -DskipTests=false`. Wrapper paths are used when present, otherwise system `mvn`; if neither exists the check is `UNAVAILABLE`.
- Gradle (`build.gradle*`, `gradlew`, `gradlew.bat`): Quick runs `-q classes`; Standard/Full/Critical run `check`. Wrapper paths are preferred; missing wrapper/tool is `UNAVAILABLE`.
- Forge never downloads dependencies or modifies build files; build scripts/plugins are project code — run only in trusted environments.
- Dependency vulnerability scanning is not auto-planned beyond the project's configured checks; use configured OWASP Dependency-Check/ecosystem tooling and record it manually.

Possible checks:
- Maven: `./mvnw test`, `./mvnw verify`
- Gradle: `./gradlew test`, `./gradlew check`
- Static analysis: configured SpotBugs, Checkstyle, Error Prone
- Dependency analysis: configured OWASP Dependency-Check or ecosystem tooling

Security review:
- Avoid unsafe Java native deserialization for untrusted data.
- Use parameterized SQL.
- Review XML parser external entity settings.
- Validate paths, URLs, and archive extraction.
- Review concurrency, secrets, TLS, and authorization boundaries.
- Check Spring/route authorization annotations and tenant scoping where applicable.
