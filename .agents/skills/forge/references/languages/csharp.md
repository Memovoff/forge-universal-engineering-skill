# C# / .NET project checks

Inspect solution/project files, `global.json`, NuGet configuration, Directory.Build files, and CI.

Possible checks:
- `dotnet build`
- `dotnet test`
- `dotnet format --verify-no-changes`
- `dotnet list package --vulnerable` where supported

Security review:
- Use parameterized database access.
- Review authentication and authorization policies.
- Avoid unsafe deserialization and dynamic code compilation with untrusted input.
- Protect secrets and connection strings.
- Review path handling, process invocation, XML parsing, cryptography, and TLS configuration.
- Enable nullable reference types and analyzers where practical.
