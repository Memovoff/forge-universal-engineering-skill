# C# / .NET project checks

Inspect solution/project files, `global.json`, NuGet configuration, Directory.Build files, and CI.

Forge helper behavior:
- `.NET build` runs `dotnet build --no-restore` when the SDK is installed; missing SDK is recorded as `UNAVAILABLE`. No restore is performed, so packages must already be restored.
- `.NET tests` runs `dotnet test --no-restore` when test projects are detected (`*Test*.csproj`, `Microsoft.NET.Test.Sdk`, xUnit/NUnit/MSTest references, or detected test files). If no test projects are detected, a `SKIPPED` record explains it.
- Full/Critical add `dotnet list package --vulnerable --include-transitive --no-restore` (dependency audit policy/network permitting); missing SDK or disabled network is recorded as `UNAVAILABLE`/`SKIPPED`.
- Forge never restores or updates NuGet packages.

Possible checks additionally:
- `dotnet format --verify-no-changes` where configured
- analyzers and nullable reference types enabled in project configuration

Security review:
- Use parameterized database access (Entity Framework LINQ/SQL parameters).
- Review authentication/authorization policies and `[Authorize]` coverage; verify tenant/user scoping.
- Avoid unsafe deserialization (BinaryFormatter, NetDataContractSerializer, TypeNameHandling.Auto) and dynamic compilation with untrusted input.
- Protect secrets and connection strings (user-secrets/key vault/environment).
- Review path handling, process invocation, XML parsing (DTD/XXE), cryptography, and TLS configuration.
- Review ASP.NET model binding, CSRF, CORS, and error page/developer exception leakage.
