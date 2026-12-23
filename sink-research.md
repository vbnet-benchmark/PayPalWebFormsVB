# Sink research: PayPalWebFormsVB (VB.NET, ASP.NET Web Forms / ASMX, .NET Framework 4.6.2)

Target project: `/home/vitor/Desktop/DefensePoint/vbnet/PayPalWebFormsVB`

## 1. Project profile (what the sinks must be compatible with)

| Item | Value | Evidence |
|---|---|---|
| Language | VB.NET (`Option Strict Off`, `Option Infer On`) | `PayPalWebFormsVB/PayPalWebFormsVB.vbproj` |
| Framework | .NET Framework 4.6.2, classic ASP.NET (`System.Web`) | `<TargetFrameworkVersion>v4.6.2</TargetFrameworkVersion>`, `Web.config:19-20` |
| Entry points | ASMX web service `ws` (`<WebMethod()>` functions, `<ScriptService()>` so JSON/AJAX callable) and the Web Forms page `paypalcheckout.aspx` | `ws.asmx.vb`, `paypalcheckout.aspx.vb` |
| Attacker input | `<WebMethod()>` parameters (e.g. `CustomId`, `OrderId`, `MerchantId`), `Request.QueryString` / `Request.Form` / `Request.Cookies` in the page | `ws.asmx.vb:15,29,53...` |
| HTTP response access | `Me.Context.Response` (WebService), `Me.Response` (Page), `HttpContext.Current.Response` (helpers) | `System.Web.Services.WebService.Context`, `System.Web.UI.Page.Response` |
| Cookie hardening in config | **none**: `Web.config` has no `<httpCookies requireSSL="true">`, so a cookie is only `Secure` if the code sets `.Secure = True` | `Web.config:18-21` |
| Error handling | `customErrors` not configured; existing code swallows exceptions with `Debug.Print` | `ws.asmx.vb:44-46` |
| References already present | `System`, `System.Web`, `System.Web.Services`, `System.Core` (System.Security.Cryptography), `System.Net.Http`, `Newtonsoft.Json` | vbproj `<Reference>` items |
| Reference to add | `System.DirectoryServices` (GAC assembly of .NET Framework, no NuGet needed) for CWE-90 | needed by `DirectorySearcher` |

All sinks below are **BCL APIs available in .NET Framework 4.6.2** (no third-party package), so they compile in the project as-is (CWE-90 only needs the `System.DirectoryServices` reference).

---

## 2. Sinks per CWE

### CWE-90: LDAP Injection

**Sink (the call that executes the LDAP query):**

| # | API (FQN) | Tainted position | Notes |
|---|---|---|---|
| 90-A | `System.DirectoryServices.DirectorySearcher.FindOne()` | the searcher's `Filter` (set via `New DirectorySearcher(root, filter)` or `.Filter = filter`) built by concatenating the attacker value | **Primary sink.** Executes the search with the injected filter. Returns the first `SearchResult`. |
| 90-B | `System.DirectoryServices.DirectorySearcher.FindAll()` | same as above | Same semantics, returns a `SearchResultCollection` (must be disposed). |

Transformers / propagators (taint carriers, not sinks): string concatenation `"(&(objectClass=user)(mail=" & x & "))"`, `String.Format("(uid={0})", x)`, VB interpolation `$"(cn={x})"`, `DirectorySearcher.Filter` property setter, `New DirectorySearcher(DirectoryEntry, String)` constructor.

Sanitizers (must NOT be on the path): escaping of `* ( ) \ NUL` per RFC 4515 (e.g. `Microsoft.Security.Application.Encoder.LdapFilterEncode`, a hand-rolled RFC 4515 escaper), strict allow-list regex (`^[0-9]+$`).

Planting idiom (VB.NET):
```vb
Dim searcher = New System.DirectoryServices.DirectorySearcher(root)
searcher.Filter = "(&(objectClass=user)(mail=" & email & "))"
'CWE-90
'SINK
Dim result = searcher.FindOne()
```

Reference: https://learn.microsoft.com/dotnet/api/system.directoryservices.directorysearcher.findone

---

### CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute

**Sink (where the session/auth cookie is created and emitted without `Secure`):**

| # | API (FQN) | Condition | Notes |
|---|---|---|---|
| 614-A | `System.Web.HttpCookieCollection.Add(HttpCookie)` reached as `Response.Cookies.Add(New HttpCookie(name, value) With {...})` | the `HttpCookie` is created with `Secure` left at its default `False`, and no `<httpCookies requireSSL="true"/>` in `Web.config` | **Primary sink.** Cookie is created (`New HttpCookie`) and added to the response **on the same line**, so the line covers both the creation and the emission. |
| 614-B | `System.Web.HttpResponse.SetCookie(HttpCookie)` | same | Equivalent emission API. |
| 614-C | `System.Web.HttpResponse.AppendCookie(HttpCookie)` | same | Equivalent emission API. |

The cookie must carry **session / auth semantics** (checkout session id, merchant console session, order capture token) so it is a *sensitive* cookie. Setting `HttpOnly = True` is fine (and adds realism); only `Secure` must be missing.

Mitigations that would make it a FP (must NOT be present): `.Secure = True`, `<httpCookies requireSSL="true"/>` in `Web.config`, `FormsAuthentication`'s `requireSSL`.

Planting idiom (VB.NET):
```vb
'CWE-614
'SINK
Me.Context.Response.Cookies.Add(New HttpCookie("PP_CHECKOUT_SESSION", sessionId) With {.HttpOnly = True, .Expires = DateTime.Now.AddMinutes(30)})
```

Reference: https://learn.microsoft.com/dotnet/api/system.web.httpcookie.secure

---

### CWE-470: Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')

**Sink (the call that resolves and instantiates the attacker-chosen class):**

| # | API (FQN) | Tainted position | Notes |
|---|---|---|---|
| 470-A | `System.Activator.CreateInstance(System.Type)` fed by `System.Type.GetType(String)` **on the same line**: `Activator.CreateInstance(Type.GetType(typeName))` | the `typeName` string (arg 0 of `Type.GetType`) | **Primary sink.** `Type.GetType` selects the class from the attacker string, `CreateInstance` runs its constructor. |
| 470-B | `System.Activator.CreateInstance(String assemblyName, String typeName)` | arg 0 and/or arg 1 | Loads an attacker-named assembly and type; returns an `ObjectHandle` (`.Unwrap()`). |

Transformers: `Trim()`, `If(String.IsNullOrEmpty(x), default, x)` fallbacks, dictionary lookups that fall back to the raw value. Planted flows let the attacker control the **whole** type name (assembly-qualified names such as `System.Diagnostics.Process, System` are accepted by `Type.GetType`), never a fixed-prefix concat that would only reach in-namespace types.

Sanitizers (must NOT be on the path): allow-list `Select Case` / `Dictionary(Of String, Type)` of known types, `GetType(...)` compile-time type, `IsAssignableFrom` check **before** `CreateInstance` (note: a check after construction does not prevent the constructor from running).

Planting idiom (VB.NET):
```vb
'CWE-470
'SINK
Dim channel = CType(Activator.CreateInstance(Type.GetType(channelType)), INotificationChannel)
```

Reference: https://learn.microsoft.com/dotnet/api/system.activator.createinstance

---

### CWE-209: Generation of Error Message Containing Sensitive Information

**Sink (the call that returns the error with sensitive data to the user in the HTTP response):**

| # | API (FQN) | Tainted position | Notes |
|---|---|---|---|
| 209-A | `System.Web.HttpResponse.Write(String)` | the written string contains `ex.ToString()` / `ex.StackTrace` **and** secrets/internal data (PayPal client id/secret, access token, raw upstream response) | **Primary sink.** Inside a `Catch ex As Exception` block, through `Me.Response` (Page) or `Me.Context.Response` / `HttpContext.Current.Response` (ASMX). |

"Source" here is the caught `Exception` plus the sensitive value (not user input), so the finding is gated as **sink-only**.

Mitigations that would make it a FP: generic message to the client with details only logged server-side, `customErrors mode="On"` *only* matters for unhandled exceptions (it does **not** protect a `Response.Write` inside a `Catch`).

Planting idiom (VB.NET):
```vb
Catch ex As Exception
    'CWE-209
    'SINK
    Me.Response.Write("Capture failed using client " & clientId & ":" & secret & " - " & ex.ToString())
```

Reference: https://learn.microsoft.com/dotnet/api/system.web.httpresponse.write

---

### CWE-321: Use of Hard-coded Cryptographic Key

**Sink (the call that uses the hard-coded key):**

| # | API (FQN) | Key position | Notes |
|---|---|---|---|
| 321-A | `System.Security.Cryptography.SymmetricAlgorithm.CreateEncryptor(Byte() rgbKey, Byte() rgbIV)` | arg 0 (`rgbKey`) is a compile-time constant (`Encoding.UTF8.GetBytes("<literal>")` or a `Byte()` literal held in a `Const`/`Shared ReadOnly`) | **Primary sink.** Works on `Aes.Create()`, `RijndaelManaged`, `AesCryptoServiceProvider`. |
| 321-B | `System.Security.Cryptography.SymmetricAlgorithm.CreateDecryptor(Byte() rgbKey, Byte() rgbIV)` | arg 0 | Same, decrypt side. |

"Source" is the literal key (not user input): gated as **sink-only**.

Mitigations that would make it a FP: key read from `Web.config` protected section / DPAPI (`ProtectedData`) / Key Vault / `MachineKey.Protect`.

Planting idiom (VB.NET):
```vb
Private Shared ReadOnly TokenKey As Byte() = Encoding.UTF8.GetBytes("Pp!Ck0ut-T0k3n-K3y-2019-Pr0d#Aes")
...
'CWE-321
'SINK
Using enc = aes.CreateEncryptor(TokenKey, iv)
```

Reference: https://learn.microsoft.com/dotnet/api/system.security.cryptography.symmetricalgorithm.createencryptor

---

## 3. Reuse plan (same sink function, many locations)

| CWE | Count requested | Sink function(s) reused | Shape |
|---|---|---|---|
| CWE-90 | 10 | `DirectorySearcher.FindOne()` / `FindAll()` | taint-flow (WebMethod / query-string param → filter → Find*) |
| CWE-614 | 10 | `Response.Cookies.Add(New HttpCookie(...))` | sink-only (cookie without `Secure`) |
| CWE-470 | 9 | `Activator.CreateInstance(Type.GetType(x))` | taint-flow (WebMethod param → type name → CreateInstance) |
| CWE-209 | 2 | `HttpResponse.Write(String)` | sink-only (exception + secret written to response) |
| CWE-321 | 2 | `SymmetricAlgorithm.CreateEncryptor` / `CreateDecryptor` | sink-only (literal key) |

## 4. Placement constraints from the specfile

The specfile `specfile/PayPalWebFormsVB.spec` pins 11 lines that must not move:

- `NotificationChannels.vb`: 17, 80
- `RemoteProbe.vb`: 10
- `Utils.vb`: 139
- `WebhookNotificationService.vb`: 62
- `ws.asmx.vb`: 53, 62, 112, 126, 142, 158

So new code goes into new files, into anchor-free files (`paypalcheckout.aspx.vb`), or strictly **below** the last anchor of an anchored file (for `ws.asmx.vb`, new `<WebMethod()>`s are appended after line 163, before `End Class`).
