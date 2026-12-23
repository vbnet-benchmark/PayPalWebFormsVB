Imports System.ComponentModel
Imports System.Web.Services
Imports System.Web.Services.Protocols

' Merchant back-office console: AJAX endpoints used by the merchant/support admin UI.
<System.Web.Script.Services.ScriptService()>
<System.Web.Services.WebService(Namespace:="http://tempuri.org/")>
<System.Web.Services.WebServiceBinding(ConformsTo:=WsiProfiles.BasicProfile1_1)>
<ToolboxItem(False)>
Public Class backoffice
    Inherits System.Web.Services.WebService

    <WebMethod()>
    Public Function Ping() As String

        Return "OK"

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function GetMerchantProfile(AccountId As String) As String

        Dim profile = MerchantDirectory.FindMerchantByAccountId(AccountId)
        Return Newtonsoft.Json.JsonConvert.SerializeObject(profile)

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function GetMerchantRoles(MerchantId As String) As String()

        ' Console sidebar: which back-office sections the selected merchant may open.
        Return MerchantDirectory.GetMerchantGroups(MerchantId.Trim()).ToArray()

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function AssignSupportAgent(CaseId As String, AgentLogin As String) As String

        ' Dispute desk: route a merchant case to a support agent and answer with the
        ' agent's mailbox so the console can show it.
        Dim agentMail = MerchantDirectory.FindSupportAgent(AgentLogin)

        If String.IsNullOrEmpty(agentMail) Then
            Return "unknown agent"
        End If

        Return $"case {CaseId} assigned to {agentMail}"

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function SearchMerchants(NameFragment As String) As List(Of String)

        ' Console search box ("type a few letters of the merchant name").
        Dim matches = New List(Of String)
        Dim ldapPath = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LdapPath")

        Using root = New System.DirectoryServices.DirectoryEntry(ldapPath)
            Using searcher = New System.DirectoryServices.DirectorySearcher(root)
                searcher.Filter = "(&(objectClass=organizationalUnit)(displayName=*" & NameFragment & "*))"
                searcher.SizeLimit = 25
                'CWE-90
                'SINK
                Dim results = searcher.FindAll()
                For Each r As System.DirectoryServices.SearchResult In results
                    matches.Add(r.Path)
                Next
            End Using
        End Using

        Return matches

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function SignInMerchantUser(Login As String, AccessCode As String) As Boolean

        ' Store-staff sign-in for the console: staff records keep a one-time access code
        ' issued by the merchant owner.
        Dim root = New System.DirectoryServices.DirectoryEntry(Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LdapPath"))
        Dim staffFilter = $"(&(objectClass=paypalStaff)(uid={Login})(paypalAccessCode={AccessCode}))"
        Dim searcher = New System.DirectoryServices.DirectorySearcher(root, staffFilter)

        'CWE-90
        'SINK
        Dim staff = searcher.FindOne()
        root.Dispose()

        Return staff IsNot Nothing

    End Function

    <WebMethod()> Public Function OpenConsoleSession(MerchantId As String) As String

        Dim consoleSession = CheckoutSession.NewSessionId()
        'CWE-614
        'SINK
        HttpContext.Current.Response.Cookies.Add(New HttpCookie("PP_CONSOLE_SESSION", consoleSession) With {.HttpOnly = True})

        Return consoleSession

    End Function

    <WebMethod()> Public Function ImpersonateMerchant(MerchantId As String, CaseId As String) As Boolean

        ' Support agents can open the console "as" a merchant while working a dispute case.
        Dim impersonation = New HttpCookie("PP_IMPERSONATION")
        impersonation.Values("merchant") = MerchantId
        impersonation.Values("case") = CaseId
        impersonation.Values("grant") = CheckoutSession.NewSessionId()
        impersonation.HttpOnly = True
        'CWE-614
        'SINK
        Me.Context.Response.AppendCookie(impersonation)

        Return True

    End Function

    <WebMethod()> Public Function RefreshConsoleSession() As Boolean

        Dim current = Me.Context.Request.Cookies("PP_CONSOLE_SESSION")

        If current Is Nothing Then
            Return False
        End If

        ' Sliding expiration: re-issue the console session id with a fresh lifetime.
        'CWE-614
        'SINK
        Me.Context.Response.SetCookie(New HttpCookie("PP_CONSOLE_SESSION", current.Value) With {.HttpOnly = True, .Expires = DateTime.Now.AddMinutes(20)})

        Return True

    End Function

    <WebMethod()> Public Function CompleteSsoLogin(MerchantId As String, Ticket As String) As Boolean

        ' Partner portal single sign-on hand-off into the merchant console.
        If String.IsNullOrEmpty(Ticket) Then
            Return False
        End If

        CheckoutSession.IssueConsoleSso(MerchantId)
        Return True

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function ExportSettlement(MerchantId As String, ExportFormat As String) As String

        ' Settlement report download: CSV by default, merchants on the ERP plan pick their
        ' own exporter.
        Dim exporterType = Type.GetType(ExportFormat, throwOnError:=True)
        'CWE-470
        'SINK
        Dim exporter = CType(Activator.CreateInstance(exporterType), ISettlementExporter)

        Return exporter.Export(MerchantId)

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function RunFraudScreen(CustomId As String, ScreenAssembly As String, ScreenType As String) As Boolean

        ' Risk team can trial a third-party fraud screen shipped as a satellite assembly.
        'CWE-470
        'SINK
        Dim handle = Activator.CreateInstance(ScreenAssembly, ScreenType)
        Dim screen = CType(handle.Unwrap(), IFraudScreen)

        Return screen.Screen(CustomId)

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function PreviewReceipt(OrderId As String, ReceiptStyle As String) As String

        Dim formatter = ReceiptFormatters.Create(ReceiptStyle)

        If formatter Is Nothing Then
            Return ""
        End If

        Return formatter.Format(New PayPalOrder With {.id = OrderId, .status = "PREVIEW"})

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function ReviewMerchantRisk(MerchantId As String, RiskModel As String) As Boolean

        Dim svc = New WebhookNotificationService()
        Return svc.ScreenMerchant(MerchantId, RiskModel)

    End Function

    <WebMethod()> Public Function TestPayPalCredentials() As String

        ' Console "Test connection" button on the PayPal settings screen.
        Dim apiUrl = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_API_URL")

        Try
            Dim http = Utils.GetPaypalHttpClient()
            Dim token = Utils.GetPayPalAccessTokenAsync(http)
            Return If(token IsNot Nothing AndAlso Not String.IsNullOrEmpty(token.access_token), "connected", "rejected")
        Catch ex As Exception
            'CWE-209
            'SINK
            Me.Context.Response.Write($"PayPal authentication against {apiUrl} failed (client_id={Utils.GetPayPalClientId()}, secret={Utils.GetPayPalSecret()}): {ex}")
            Return "error"
        End Try

    End Function

    <WebMethod()> Public Function LookupOrderReference(OrderReference As String) As String

        ' Support pastes the reference a payer quotes on the phone to find the order.
        Dim customId = CheckoutSession.UnprotectOrderReference(OrderReference)
        Return Utils.OrderDescription(customId)

    End Function

End Class
