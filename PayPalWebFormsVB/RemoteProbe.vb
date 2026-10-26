Public Class RemoteProbe

    Public Shared Function Ping(TargetUrl As String) As Boolean

        Dim ok As Boolean = False

        Try
            Dim client = New System.Net.Http.HttpClient()
            ' SINK: PLANTED-VB-HR-133
            Dim response = client.GetAsync(TargetUrl).Result
            ok = response.IsSuccessStatusCode
        Catch ex As Exception
            Debug.Print(ex.Message)
        End Try

        Return ok

    End Function

    Public Shared Function PingSafe(TargetUrl As String, AllowedHostsCsv As String) As Boolean

        Dim ok As Boolean = False

        Try
            Dim uri As Uri = Nothing

            If Uri.TryCreate(TargetUrl, UriKind.Absolute, uri) AndAlso RemoteProbe.HostAllowed(uri, AllowedHostsCsv) Then
                Dim client = New System.Net.Http.HttpClient()
                ' SAFE_SINK: PLANTED-VB-HR-133-safe
                Dim response = client.GetAsync(uri.AbsoluteUri).Result
                ok = response.IsSuccessStatusCode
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
