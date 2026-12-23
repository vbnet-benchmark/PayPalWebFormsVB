Public Interface INotificationChannel

    Function Ping(NotifyUrl As String) As Boolean

End Interface

Public Class LegacyWebhookChannel
    Implements INotificationChannel

    Public Function Ping(NotifyUrl As String) As Boolean Implements INotificationChannel.Ping

        Dim ok As Boolean = False

        Try
            Dim client = New System.Net.WebClient()
            ' SINK: PLANTED-VB-HR-134
            Dim data = client.DownloadData(NotifyUrl)
            ok = (data IsNot Nothing)
        Catch ex As Exception
            Debug.Print(ex.Message)
        End Try

        Return ok

    End Function

End Class

Public Class ModernWebhookChannel
    Implements INotificationChannel

    Public Function Ping(NotifyUrl As String) As Boolean Implements INotificationChannel.Ping

        Dim ok As Boolean = False

        Try
            Dim allowedHosts = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_AllowedWebhookHosts")
            Dim uri As Uri = Nothing

            If Uri.TryCreate(NotifyUrl, UriKind.Absolute, uri) AndAlso ModernWebhookChannel.HostAllowed(uri, allowedHosts) Then
                Dim client = New System.Net.WebClient()
                ' SAFE_SINK: PLANTED-VB-HR-134-safe
                Dim data = client.DownloadData(uri.AbsoluteUri)
                ok = (data IsNot Nothing)
            End If
        Catch ex As Exception
            Debug.Print(ex.Message)
        End Try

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

End Class

Public Class NotificationChannelFactory

    Public Shared Function GetChannel(MerchantId As String) As INotificationChannel

        ' Merchants that have not yet migrated off the original, unrestricted webhook-ping
        ' implementation keep using it; every other (new) merchant gets the allow-listed one.
        Dim legacyMerchants = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LegacyWebhookMerchants")

        If legacyMerchants IsNot Nothing AndAlso legacyMerchants.Split(","c).Select(Function(m) m.Trim()).Contains(MerchantId) Then
            Return New LegacyWebhookChannel()
        End If

        Return New ModernWebhookChannel()

    End Function

    Public Shared Function GetChannelForProvider(channelProvider As String) As INotificationChannel

        ' Partner integrations register their own channel implementation and the console
        ' stores the provider's type name next to the merchant.
        If String.IsNullOrEmpty(channelProvider) Then
            Return New ModernWebhookChannel()
        End If

        'CWE-470
        'SINK
        Return CType(Activator.CreateInstance(Type.GetType(channelProvider)), INotificationChannel)

    End Function

End Class
