Imports System.Security.Cryptography

' Checkout session helpers shared by the checkout page and the AJAX web services.
Public Class CheckoutSession

    Public Shared Function NewSessionId() As String

        Return Guid.NewGuid().ToString("N")

    End Function

    Public Shared Sub IssueCheckoutCookie(sessionId As String)

        Dim checkoutCookie = New HttpCookie("PP_CHECKOUT_SESSION", sessionId)
        checkoutCookie.HttpOnly = True
        checkoutCookie.Path = "/"
        'CWE-614
        'SINK
        HttpContext.Current.Response.Cookies.Add(checkoutCookie)

    End Sub

    Public Shared Sub IssueCaptureCookie(orderId As String)

        ' Receipt page reads this cookie to show the captured order without asking the
        ' payer to sign in again.
        'CWE-614
        'SINK
        HttpContext.Current.Response.AppendCookie(New HttpCookie("PP_CAPTURE_TOKEN", orderId & ":" & NewSessionId()) With {.HttpOnly = True, .Expires = DateTime.Now.AddHours(1)})

    End Sub

    Public Shared Function IssueConsoleSso(merchantId As String) As String

        Dim ssoSession = NewSessionId()
        'CWE-614
        'SINK
        HttpContext.Current.Response.Cookies.Add(New HttpCookie("PP_CONSOLE_SSO", ssoSession) With {.HttpOnly = True, .Domain = Nothing})

        Return ssoSession

    End Function

    Private Shared ReadOnly OrderReferenceKey As Byte() = Encoding.UTF8.GetBytes("Q7v!pP2x#Lr9@Wk4$Hs8&Nd3*Zf6^Tb1")

    Public Shared Function ProtectOrderReference(customId As String) As String

        ' Opaque order reference handed to the browser instead of the raw CustomId.
        Using aes = System.Security.Cryptography.Aes.Create()
            Dim iv = New Byte(15) {}
            RandomNumberGenerator.Create().GetBytes(iv)
            'CWE-321
            'SINK
            Using encryptor = aes.CreateEncryptor(OrderReferenceKey, iv)
                Dim plain = Encoding.UTF8.GetBytes(customId)
                Dim cipher = encryptor.TransformFinalBlock(plain, 0, plain.Length)
                Return Convert.ToBase64String(iv.Concat(cipher).ToArray())
            End Using
        End Using

    End Function

    Public Shared Function UnprotectOrderReference(orderReference As String) As String

        Dim packed = Convert.FromBase64String(orderReference)
        Dim iv = packed.Take(16).ToArray()
        Dim cipher = packed.Skip(16).ToArray()

        Using aes = New RijndaelManaged()
            'CWE-321
            'SINK
            Using decryptor = aes.CreateDecryptor(OrderReferenceKey, iv)
                Return Encoding.UTF8.GetString(decryptor.TransformFinalBlock(cipher, 0, cipher.Length))
            End Using
        End Using

    End Function

End Class
