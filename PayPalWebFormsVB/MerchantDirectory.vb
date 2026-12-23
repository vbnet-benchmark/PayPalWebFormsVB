Imports System.DirectoryServices

' Merchant / payer / support-staff lookups against the merchants directory (AD/LDAP).
' Entries are created by the onboarding team; the checkout and the back-office console
' only read them.
Public Class MerchantDirectory

    Private Shared Function OpenRoot() As DirectoryEntry

        Dim path = Web.Configuration.WebConfigurationManager.AppSettings("PayPal_LdapPath")
        Return New DirectoryEntry(path)

    End Function

    Private Shared Function ReadAttribute(result As SearchResult, name As String) As String

        If result Is Nothing OrElse Not result.Properties.Contains(name) Then
            Return ""
        End If

        Return Convert.ToString(result.Properties(name)(0))

    End Function

    Public Shared Function FindMerchantByEmail(email As String) As String

        Using root = OpenRoot()
            Dim searcher = New DirectorySearcher(root)
            searcher.Filter = "(&(objectClass=user)(mail=" & email & "))"
            searcher.PropertiesToLoad.Add("merchantId")
            'CWE-90
            'SINK
            Dim result = searcher.FindOne()
            Return ReadAttribute(result, "merchantId")
        End Using

    End Function

    Public Shared Function FindMerchantByAccountId(accountId As String) As Dictionary(Of String, String)

        Dim profile = New Dictionary(Of String, String)
        Dim root = OpenRoot()
        Dim searcher = New DirectorySearcher(root, String.Format("(&(objectClass=organizationalUnit)(paypalAccountId={0}))", accountId))
        'CWE-90
        'SINK
        Dim result = searcher.FindOne()

        If result IsNot Nothing Then
            profile("name") = ReadAttribute(result, "displayName")
            profile("email") = ReadAttribute(result, "mail")
            profile("country") = ReadAttribute(result, "c")
        End If

        root.Dispose()
        Return profile

    End Function

    Public Shared Function GetMerchantGroups(merchantId As String) As List(Of String)

        Dim groups = New List(Of String)

        Using root = OpenRoot()
            Dim searcher = New DirectorySearcher(root)
            searcher.Filter = $"(&(objectClass=group)(member=merchantId={merchantId},OU=Merchants,DC=merchants,DC=example,DC=com))"
            searcher.PropertiesToLoad.Add("cn")
            'CWE-90
            'SINK
            Using results = searcher.FindAll()
                For Each entry As SearchResult In results
                    groups.Add(ReadAttribute(entry, "cn"))
                Next
            End Using
        End Using

        Return groups

    End Function

    Public Shared Function FindSupportAgent(agentLogin As String) As String

        Dim root = OpenRoot()
        Dim searcher = New DirectorySearcher(root)
        searcher.SearchScope = SearchScope.Subtree
        searcher.Filter = "(&(objectCategory=person)(sAMAccountName=" & agentLogin & ")(department=Merchant Support))"
        'CWE-90
        'SINK
        Dim agent = searcher.FindOne()
        Dim mail = ReadAttribute(agent, "mail")
        root.Dispose()

        Return mail

    End Function

    Public Shared Function IsPayerBlocked(payerEmail As String) As Boolean

        Using root = OpenRoot()
            Dim blockedPayers = New DirectorySearcher(root, "(&(objectClass=paypalBlockedPayer)(mail=" & payerEmail & "))")
            blockedPayers.SizeLimit = 1
            'CWE-90
            'SINK
            Return blockedPayers.FindOne() IsNot Nothing
        End Using

    End Function

End Class
