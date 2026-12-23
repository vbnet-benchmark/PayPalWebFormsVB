Imports System.ComponentModel
Imports System.Web.Services
Imports System.Web.Services.Protocols
Imports Newtonsoft.Json

' Para permitir que se llame a este servicio web desde un script, usando ASP.NET AJAX, quite la marca de comentario de la línea siguiente.
<System.Web.Script.Services.ScriptService()>
<System.Web.Services.WebService(Namespace:="http://tempuri.org/")> _
<System.Web.Services.WebServiceBinding(ConformsTo:=WsiProfiles.BasicProfile1_1)> _
<ToolboxItem(False)> _
Public Class ws
    Inherits System.Web.Services.WebService

    <WebMethod()>
    Public Function CreateOrder(CustomId As String) As String

        Dim http = Utils.GetPaypalHttpClient()
        Dim accessToken = Utils.GetPayPalAccessTokenAsync(http)
        Dim order = ""
        Dim currency = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_currency")

        order = Utils.PayPalCreateOrder(http, accessToken, CustomId, currency, Utils.OrderAmount(CustomId), Utils.OrderDescription(CustomId))

        Return order

    End Function

    <WebMethod()>
    Public Function ApproveOrder(CustomId As String, OrderId As String) As String

        Dim ret = ""

        Try
            Dim http = Utils.GetPaypalHttpClient()
            Dim accessToken = Utils.GetPayPalAccessTokenAsync(http)

            Dim jsonorder = Utils.PayPalCapturePayment(http, accessToken, OrderId)

            Dim order = JsonConvert.DeserializeObject(Of PayPalOrder)(jsonorder)

            ' TODO: With CustomId and order check integrity and register in you system
            ret = "OK"

        Catch ex As Exception
            Debug.Print(ex.Message & vbCrLf & ex.StackTrace)
        End Try

        Return ret

    End Function

    <WebMethod()>
    Public Function VerifyWebhookUrl(WebhookUrl As String) As String

        ' Merchant-configured IPN/webhook URL: verify it responds before the webhook is
        ' saved as active.
        Dim ret As String = "unreachable"

        Try
            Dim client = New System.Net.WebClient()
            ' SINK: PLANTED-VB-HR-131
            Dim body = client.DownloadString(WebhookUrl)
            ret = "reachable"
        Catch ex As Exception
            Debug.Print(ex.Message)
        End Try

        Return ret

    End Function

    <WebMethod()>
    Public Function VerifyWebhookUrlSafe(WebhookUrl As String) As String

        Dim ret As String = "unreachable"

        Try
            Dim allowedHosts = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_AllowedWebhookHosts")
            Dim uri As Uri = Nothing

            If Uri.TryCreate(WebhookUrl, UriKind.Absolute, uri) AndAlso Me.WebhookHostAllowed(uri, allowedHosts) Then
                Dim client = New System.Net.WebClient()
                ' SAFE_SINK: PLANTED-VB-HR-131-safe
                Dim body = client.DownloadString(uri.AbsoluteUri)
                ret = "reachable"
            End If
        Catch ex As Exception
            Debug.Print(ex.Message)
        End Try

        Return ret

    End Function

    Private Function WebhookHostAllowed(uri As Uri, AllowedHostsCsv As String) As Boolean

        If String.IsNullOrEmpty(AllowedHostsCsv) Then
            Return False
        End If

        For Each candidate In AllowedHostsCsv.Split(","c)
            If String.Equals(uri.Host, candidate.Trim(), StringComparison.OrdinalIgnoreCase) Then
                Return True
            End If
        Next

        Return False

    End Function

    <WebMethod()>
    Public Function PreviewMerchantLogo(LogoUrl As String) As Boolean

        Return Utils.FetchRemoteLogoBytes(LogoUrl)

    End Function

    <WebMethod()>
    Public Function PreviewMerchantLogoSafe(LogoUrl As String) As Boolean

        Return Utils.FetchRemoteLogoBytesSafe(LogoUrl)

    End Function

    <WebMethod()>
    Public Function RegisterWebhook(MerchantId As String, NotifyUrl As String) As Boolean

        Dim svc = New WebhookNotificationService()
        Return svc.RegisterWebhook(MerchantId, NotifyUrl)

    End Function

    <WebMethod()>
    Public Function RegisterWebhookSafe(MerchantId As String, NotifyUrl As String) As Boolean

        Dim svc = New WebhookNotificationService()
        Return svc.RegisterWebhookSafe(MerchantId, NotifyUrl)

    End Function

    <WebMethod()>
    Public Function RegisterWebhookWithPath(MerchantId As String, NotifyBaseUrl As String, NotifyPath As String) As Boolean

        Dim svc = New WebhookNotificationService()
        Return svc.RegisterWebhookWithPath(MerchantId, NotifyBaseUrl, NotifyPath)

    End Function

    <WebMethod()>
    Public Function RegisterWebhookWithPathSafe(MerchantId As String, NotifyBaseUrl As String, NotifyPath As String) As Boolean

        Dim svc = New WebhookNotificationService()
        Return svc.RegisterWebhookWithPathSafe(MerchantId, NotifyBaseUrl, NotifyPath)

    End Function

    <WebMethod()>
    Public Function DispatchWebhookPing(MerchantId As String, NotifyUrl As String) As Boolean

        Dim channel As INotificationChannel = NotificationChannelFactory.GetChannel(MerchantId)
        Return channel.Ping(NotifyUrl)

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function LookupMerchantByEmail(Email As String) As String

        ' Checkout "pay a merchant by e-mail" box: resolve the merchant account from the
        ' e-mail typed by the payer.
        Dim normalized = Email.Trim()
        Return MerchantDirectory.FindMerchantByEmail(normalized)

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function CreateOrderForPayer(CustomId As String, PayerEmail As String) As String

        ' Guest checkout: the payer types an e-mail before the PayPal button is shown;
        ' payers flagged by risk ops are refused before any order is created.
        If MerchantDirectory.IsPayerBlocked(PayerEmail) Then
            Return ""
        End If

        Dim http = Utils.GetPaypalHttpClient()
        Dim accessToken = Utils.GetPayPalAccessTokenAsync(http)
        Dim currency = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_currency")

        Return Utils.PayPalCreateOrder(http, accessToken, CustomId, currency, Utils.OrderAmount(CustomId), Utils.OrderDescription(CustomId))

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function ResolveMerchantDisplayName(MerchantId As String) As String

        Dim ldapPath = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LdapPath")

        Using root = New System.DirectoryServices.DirectoryEntry(ldapPath)
            Dim searcher = New System.DirectoryServices.DirectorySearcher(root)
            searcher.Filter = "(merchantId=" & MerchantId & ")"
            searcher.PropertiesToLoad.Add("displayName")
            'CWE-90
            'SINK
            Dim merchant = searcher.FindOne()

            If merchant Is Nothing OrElse Not merchant.Properties.Contains("displayName") Then
                Return MerchantId
            End If

            Return Convert.ToString(merchant.Properties("displayName")(0))
        End Using

    End Function

    'CWE-90
    'SOURCE
    <WebMethod()> Public Function ListMerchantStores(MerchantId As String, City As String) As List(Of String)

        ' "Pick up in store" option on the checkout page.
        Dim stores = New List(Of String)
        Dim storeFilter = String.Format("(&(objectClass=paypalStore)(merchantId={0})(l={1}))", MerchantId, City)
        Dim root = New System.DirectoryServices.DirectoryEntry(Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LdapPath"))
        Dim searcher = New System.DirectoryServices.DirectorySearcher(root, storeFilter, {"cn", "street"})

        'CWE-90
        'SINK
        For Each store As System.DirectoryServices.SearchResult In searcher.FindAll()
            stores.Add(Convert.ToString(store.Properties("cn")(0)))
        Next

        root.Dispose()
        Return stores

    End Function

    <WebMethod()> Public Function StartCheckoutSession(CustomId As String) As String

        ' Called by the checkout page before the PayPal button renders: binds the browser
        ' to the order being paid.
        Dim sessionId = CheckoutSession.NewSessionId()
        'CWE-614
        'SINK
        Me.Context.Response.Cookies.Add(New HttpCookie("PP_CHECKOUT_SESSION", sessionId) With {.HttpOnly = True, .Expires = DateTime.Now.AddMinutes(30)})

        Return sessionId

    End Function

    <WebMethod()> Public Function RememberPayer(PayerId As String) As Boolean

        ' "Keep me signed in" on the guest checkout: lets a returning payer skip the
        ' e-mail step for two weeks.
        If String.IsNullOrEmpty(PayerId) Then
            Return False
        End If

        Dim rememberToken = Convert.ToBase64String(Guid.NewGuid().ToByteArray())
        'CWE-614
        'SINK
        Me.Context.Response.SetCookie(New HttpCookie("PP_PAYER_AUTH", rememberToken) With {.HttpOnly = True, .Expires = DateTime.Now.AddDays(14)})

        Return True

    End Function

    <WebMethod()> Public Function ResumeCheckout(CustomId As String) As String

        ' Payer came back from the PayPal pop-up on a new tab: hand out a fresh checkout
        ' session for the same order.
        Dim sessionId = CheckoutSession.NewSessionId()
        CheckoutSession.IssueCheckoutCookie(sessionId)

        Return Utils.OrderDescription(CustomId)

    End Function

    <WebMethod()> Public Function ApproveOrderWithReceipt(CustomId As String, OrderId As String) As String

        Dim http = Utils.GetPaypalHttpClient()
        Dim accessToken = Utils.GetPayPalAccessTokenAsync(http)
        Dim order = JsonConvert.DeserializeObject(Of PayPalOrder)(Utils.PayPalCapturePayment(http, accessToken, OrderId))

        If order Is Nothing OrElse order.status <> "COMPLETED" Then
            Return "KO"
        End If

        CheckoutSession.IssueCaptureCookie(order.id)
        Return "OK"

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function TestNotificationChannel(MerchantId As String, ChannelProvider As String) As Boolean

        ' "Send test notification" button: pings the platform health endpoint through the
        ' channel implementation picked in the console.
        Dim channel = NotificationChannelFactory.GetChannelForProvider(ChannelProvider)
        Return channel.Ping(Web.Configuration.WebConfigurationManager.AppSettings("PayPal_API_URL"))

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function FormatOrderReceipt(OrderId As String, ReceiptStyle As String) As String

        Dim style = If(String.IsNullOrEmpty(ReceiptStyle), GetType(TextReceiptFormatter).AssemblyQualifiedName, ReceiptStyle.Trim())
        'CWE-470
        'SINK
        Dim formatter = CType(Activator.CreateInstance(Type.GetType(style)), IReceiptFormatter)

        Return formatter.Format(New PayPalOrder With {.id = OrderId, .status = "COMPLETED"})

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function QuoteOrderAmount(CustomId As String, Currency As String, RateProvider As String) As Double

        ' Multi-currency price preview shown under the PayPal button.
        Return Utils.QuoteAmount(Utils.OrderAmount(CustomId), Currency, RateProvider)

    End Function

    'CWE-470
    'SOURCE
    <WebMethod()> Public Function CreateScreenedOrder(CustomId As String, RiskModel As String) As String

        Dim modelName = RiskModel.Trim()
        'CWE-470
        'SINK
        Dim screen As IFraudScreen = Activator.CreateInstance(Type.GetType(modelName))

        If Not screen.Screen(CustomId) Then
            Return ""
        End If

        Dim http = Utils.GetPaypalHttpClient()
        Dim accessToken = Utils.GetPayPalAccessTokenAsync(http)
        Dim currency = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_currency")

        Return Utils.PayPalCreateOrder(http, accessToken, CustomId, currency, Utils.OrderAmount(CustomId), Utils.OrderDescription(CustomId))

    End Function

    <WebMethod()> Public Function GetOrderReference(CustomId As String) As String

        Return CheckoutSession.ProtectOrderReference(CustomId)

    End Function

End Class