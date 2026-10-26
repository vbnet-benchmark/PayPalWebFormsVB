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

End Class