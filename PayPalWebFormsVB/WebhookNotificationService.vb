Public Class WebhookNotificationService

    Public Function RegisterWebhook(MerchantId As String, NotifyUrl As String) As Boolean

        ' Persist the merchant's requested notification URL, then confirm it is actually
        ' reachable before the webhook is marked active.
        Return Me.ProbeEndpoint(NotifyUrl)

    End Function

    Public Function RegisterWebhookSafe(MerchantId As String, NotifyUrl As String) As Boolean

        Return Me.ProbeEndpointSafe(NotifyUrl)

    End Function

    Private Function ProbeEndpoint(NotifyUrl As String) As Boolean

        Return RemoteProbe.Ping(NotifyUrl)

    End Function

    Private Function ProbeEndpointSafe(NotifyUrl As String) As Boolean

        Dim allowedHosts = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_AllowedWebhookHosts")
        Return RemoteProbe.PingSafe(NotifyUrl, allowedHosts)

    End Function

    Public Function RegisterWebhookWithPath(MerchantId As String, NotifyBaseUrl As String, NotifyPath As String) As Boolean

        ' A second, newer registration form: the notification base URL and the per-merchant
        ' callback path are collected as two separate fields and combined before the webhook
        ' config is probed.
        Dim cfg = New WebhookConfig()
        cfg.MerchantId = MerchantId
        cfg.FullUrl = NotifyBaseUrl & NotifyPath

        Return Me.ProbeWithRetry(cfg)

    End Function

    Public Function RegisterWebhookWithPathSafe(MerchantId As String, NotifyBaseUrl As String, NotifyPath As String) As Boolean

        Dim cfg = New WebhookConfig()
        cfg.MerchantId = MerchantId
        cfg.FullUrl = NotifyBaseUrl & NotifyPath

        Return Me.ProbeWithRetrySafe(cfg)

    End Function

    Private Function ProbeWithRetry(cfg As WebhookConfig) As Boolean

        Dim ok As Boolean = False

        For attempt = 1 To 3

            Try
                Dim client = New System.Net.Http.HttpClient()
                ' SINK: PLANTED-VB-HR-135
                Dim response = client.GetAsync(cfg.FullUrl).Result
                ok = response.IsSuccessStatusCode
            Catch ex As Exception
                Debug.Print(ex.Message)
            End Try

            If ok Then
                Exit For
            End If

        Next

        Return ok

    End Function

    Private Function ProbeWithRetrySafe(cfg As WebhookConfig) As Boolean

        Dim ok As Boolean = False
        Dim allowedHosts = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_AllowedWebhookHosts")
        Dim uri As Uri = Nothing

        If Not Uri.TryCreate(cfg.FullUrl, UriKind.Absolute, uri) Then
            Return False
        End If

        If Not WebhookNotificationService.HostAllowed(uri, allowedHosts) Then
            Return False
        End If

        For attempt = 1 To 3

            Try
                Dim client = New System.Net.Http.HttpClient()
                ' SAFE_SINK: PLANTED-VB-HR-135-safe
                Dim response = client.GetAsync(uri.AbsoluteUri).Result
                ok = response.IsSuccessStatusCode
            Catch ex As Exception
                Debug.Print(ex.Message)
            End Try

            If ok Then
                Exit For
            End If

        Next

        Return ok

    End Function

    Private Shared Function HostAllowed(uri As Uri, AllowedHostsCsv As String) As Boolean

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

    Public Function ScreenMerchant(MerchantId As String, RiskModel As String) As Boolean

        ' Webhooks are only activated for merchants that pass the selected risk model.
        Dim modelType = Type.GetType(RiskModel)
        'CWE-470
        'SINK
        Dim screen = CType(Activator.CreateInstance(modelType), IFraudScreen)

        Return screen.Screen(MerchantId)

    End Function

End Class
