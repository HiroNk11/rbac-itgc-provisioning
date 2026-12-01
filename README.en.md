# Milestone 1 — access-request intake and auditing, .NET 10

[English](README.en.md) · [Español](README.md)

A buildable Domain → Application → Api solution. The in-memory adapter lives in `Api/Storage`; Domain has no ASP.NET Core dependency and the MVP uses no external NuGet packages.

This milestone **records Pending or Rejected requests; it does not provision accounts**. The previous `Rbac.Core` prototype and the supplied reference types should not be combined with duplicate definitions. The architecture document describes the target, not an assertion that every target component is implemented.

## Components

- `Domain/AuditEvent.cs`: sealed read-only event, immutable collections, schema-deterministic UTF-8 JSON and SHA-256.
- `Domain/ProvisioningRequest.cs`: immutable request and reference states/enums.
- `Domain/SodPolicyValidator.cs`: Operator/Approver and Administrator/Auditor conflicts.
- `Application/SubmitRequest.cs`: contract, validation, handler and persistence port.
- `Api/Storage/InMemoryProvisioningStore.cs`: atomic registration, hash chain and idempotency.
- `Api/Security/`: validated API-key configuration and authentication before JSON binding.
- `Api/Program.cs`: dependency injection, serialization and endpoints.

[CODE.md](CODE.md) collects the implementation. The earlier architecture discussed below is context, not a claim that a separate architecture document is included here.

## Configure and run

Requires .NET SDK 10. From the repository root in PowerShell:

```powershell
Copy-Item Api/appsettings.Example.json Api/appsettings.json
$env:ApiKey__Key = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
dotnet build RbacItgc.slnx
dotnet run --no-build --project Api --urls http://127.0.0.1:5080
```

`ActorId` comes from JSON; the environment key overrides its empty JSON value. Real `appsettings.json` is ignored. JSON does not encrypt secrets; never publish real settings or log the header. User Secrets are another development option. There is no default key: invalid settings prevent startup. Changing credentials requires a restart.

The key identifies a configured technical principal, not a verified human identity. All endpoints require it. Missing, empty, repeated or invalid headers return 401. Fixed-size hashes are compared with `FixedTimeEquals`.

## HTTP example

```http
POST http://127.0.0.1:5080/api/v1/requests
X-Api-Key: <local-key>
Content-Type: application/json

{
  "externalId": "hr-2026-0001",
  "userId": "employee-001",
  "operation": "Create",
  "roles": ["Operator"],
  "expectedVersion": 0,
  "reason": "Ticket IAM-1001"
}
```

Returns 202 and `Location: /api/v1/requests/{id}`. GET returns the stored request or 404. Conflicting SoD roles produce 202 with `Status=Rejected` and a rejection code: the **record** was accepted, not access approved.

Missing/unknown/null/invalid fields, numeric enum values and extra fields return 400. Disable requires empty roles. Repeating the same `externalId` and normalized content returns the same ID without adding an event; changed content or actor returns 409. Role order/duplicates do not change identity. Identifiers are not trimmed or case-normalized.

## Atomicity and concurrency

A `ConcurrentDictionary` alone cannot atomically update both a request and a global audit chain. A `System.Threading.Lock` coordinates an immutable state containing requests, the external-ID index and history. Under one lock, the store checks idempotency, obtains `PreviousHash`, creates the event and builds the next state. `Volatile.Write` publishes one complete reference; readers use `Volatile.Read` snapshots. A failed event construction publishes no partial state.

These guarantees apply to one process and one singleton store. Memory growth is unbounded in this demo, restart loses all data and no distributed coordination/persistence is provided.

## Hash format and evidence limits

```text
Hash = HEX_UPPER(SHA256(JSON_UTF8(event with empty Hash and included PreviousHash)))
```

Do not prepend another `PreviousHash` outside the JSON. `GetHashPayloadUtf8` exposes the exact bytes and `CalculateHash` recalculates the digest. Property order is explicit, enum values are strings, timestamps are UTC and JSON is unindented. `RequestedRoles` is recorded; `Before`/`After` remain null because intake does not read or modify accounts.

The schema differs from the older .NET 8 `AuditEntry`; chains are not interchangeable. Cross-platform interoperability requires a frozen/versioned canonical format. The current checks cover this .NET schema and independent Python recalculation.

Public APIs make the event immutable, but a process administrator could rewrite memory. An unanchored chain cannot detect full rewrites or tail truncation. WORM storage, permission separation and signed external anchoring remain future work.

`ExpectedVersion` is validated as nonnegative and retained. Actual account existence/version checks belong to the future worker before Create/ReplaceRoles/Disable. ReplaceRoles describes the complete final role set. Reactivation and Succeeded are outside this milestone.

## Verification

```powershell
dotnet build RbacItgc.slnx
dotnet run --no-build --project Tests
python Tests/smoke.py
```

Recorded verification on 2026-11-04 used SDK 10.0.402/runtime 10.0.13: zero build warnings/errors, 19 domain/application/store checks and real HTTP concurrency checks. The HTTP script verified 63 continuously sequenced events and independently recalculated their hashes, then stopped its API process. That environment used a local restore source and a one-run `NuGetAudit=false` argument; project audit configuration was not changed. This translation does not claim a new test run.

References: [ASP.NET Core configuration](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/configuration/?view=aspnetcore-10.0), [Minimal APIs](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/minimal-apis?view=aspnetcore-10.0). Detailed design documents retain their original language.
