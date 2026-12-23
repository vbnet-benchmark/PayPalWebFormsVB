Public Class paypalcheckout
    Inherits System.Web.UI.Page

    Protected Property CustomId As String
    Protected Property MerchantName As String

    Protected Sub Page_Load(ByVal sender As Object, ByVal e As System.EventArgs) Handles Me.Load

        ' TODO: retrieve from request or session the CustomId
        CustomId = "1234567"

        ' Hosted checkout links carry the merchant reference so the page can greet the
        ' payer with the merchant's display name.
        'CWE-90
        'SOURCE
        Dim merchantRef = Request.QueryString("merchant")
        MerchantName = LookupMerchantName(merchantRef)

    End Sub

    Protected Function PayPal_locale() As String

        Return Web.Configuration.WebConfigurationManager.AppSettings("PayPal_locale")

    End Function

    Protected Function PayPal_currency() As String

        Return Web.Configuration.WebConfigurationManager.AppSettings("PayPal_currency")

    End Function

    Protected Function PayPal_ClientId() As String

        Return Utils.GetPayPalClientId()

    End Function

    Protected Function OrderAmount() As String

        Return Format(Utils.OrderAmount(CustomId), "0.00") & " " & Web.Configuration.WebConfigurationManager.AppSettings("PayPal_currency")

    End Function

    Protected Function OrderDescription() As String

        Return Utils.OrderDescription(CustomId)

    End Function

    Protected Function OrderState() As String

        Dim message As String

        If Utils.PaymentCompleted(CustomId) Then
            message = "Payment completed"
        Else
            message = "Pending payment"
        End If

        Return message

    End Function

    Protected Function PayPalButtonHidden() As String

        Dim ret = ""

        If Utils.PaymentCompleted(CustomId) Then
            ret = "hidden"
        End If

        Return ret

    End Function

    Private Function LookupMerchantName(merchantRef As String) As String

        If String.IsNullOrEmpty(merchantRef) Then
            Return ""
        End If

        Dim root = New System.DirectoryServices.DirectoryEntry(Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LdapPath"))
        Dim searcher = New System.DirectoryServices.DirectorySearcher(root)
        searcher.Filter = "(&(objectClass=organizationalUnit)(merchantRef=" & merchantRef & "))"
        'CWE-90
        'SINK
        Dim merchant = searcher.FindOne()
        root.Dispose()

        If merchant Is Nothing OrElse Not merchant.Properties.Contains("displayName") Then
            Return ""
        End If

        Return Convert.ToString(merchant.Properties("displayName")(0))

    End Function

    Protected Sub Page_PreRender(ByVal sender As Object, ByVal e As System.EventArgs) Handles Me.PreRender

        ' The AJAX calls made by the PayPal button are tied to this browser through the
        ' checkout session cookie.
        If Request.Cookies("PP_CHECKOUT_SESSION") Is Nothing Then
            'CWE-614
            'SINK
            Response.Cookies.Add(New HttpCookie("PP_CHECKOUT_SESSION", CheckoutSession.NewSessionId()) With {.HttpOnly = True})
        End If

    End Sub

    Protected Sub Page_LoadComplete(ByVal sender As Object, ByVal e As System.EventArgs) Handles Me.LoadComplete

        ' Order-scoped payer session, valid only while this order is pending.
        If Not Utils.PaymentCompleted(CustomId) Then
            Dim payerSession = New HttpCookie("PP_PAYER_SESSION", CustomId & "." & CheckoutSession.NewSessionId())
            payerSession.HttpOnly = True
            payerSession.Expires = DateTime.Now.AddMinutes(45)
            'CWE-614
            'SINK
            Response.SetCookie(payerSession)
        End If

    End Sub

    Protected Property ThemeCss As String

    Protected Sub Page_Init(ByVal sender As Object, ByVal e As System.EventArgs) Handles Me.Init

        ' White-label checkout: partner sites link here with their own theme.
        'CWE-470
        'SOURCE
        Dim themeKey = Request.QueryString("theme")
        ThemeCss = ResolveCheckoutTheme(themeKey).CssClass()

    End Sub

    Private Function ResolveCheckoutTheme(themeKey As String) As ICheckoutTheme

        If String.IsNullOrEmpty(themeKey) Then
            Return New DefaultCheckoutTheme()
        End If

        'CWE-470
        'SINK
        Return DirectCast(Activator.CreateInstance(Type.GetType(themeKey)), ICheckoutTheme)

    End Function

    Protected Sub Page_PreRenderComplete(ByVal sender As Object, ByVal e As System.EventArgs) Handles Me.PreRenderComplete

        ' PayPal redirects the payer back here with ?token=<order id> after approval.
        Dim returnedOrder = Request.QueryString("token")

        If String.IsNullOrEmpty(returnedOrder) Then
            Return
        End If

        Try
            Dim http = Utils.GetPaypalHttpClient()
            Dim accessToken = Utils.GetPayPalAccessTokenAsync(http)
            Dim order = Newtonsoft.Json.JsonConvert.DeserializeObject(Of PayPalOrder)(Utils.PayPalCapturePayment(http, accessToken, returnedOrder))
            CheckoutSession.IssueCaptureCookie(order.id)
        Catch ex As Exception
            'CWE-209
            'SINK
            Response.Write("<pre>Capture failed using client " & Utils.GetPayPalClientId() & ":" & Utils.GetPayPalSecret() & vbCrLf & ex.ToString() & "</pre>")
        End Try

    End Sub

End Class