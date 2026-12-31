# Java project checks

Inspect Maven/Gradle wrapper, build files, toolchain, dependency locks/catalogs, and CI.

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
