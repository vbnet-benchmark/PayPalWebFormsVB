' Pluggable pieces of the checkout: merchants can ship their own implementation in a
' satellite assembly and select it by type name in the merchant console.

Public Interface IReceiptFormatter
    Function Format(order As PayPalOrder) As String
End Interface

Public Class TextReceiptFormatter
    Implements IReceiptFormatter

    Public Function Format(order As PayPalOrder) As String Implements IReceiptFormatter.Format
        If order Is Nothing Then
            Return ""
        End If
        Return $"Order {order.id} - {order.status}"
    End Function
End Class

Public Interface ISettlementExporter
    Function Export(merchantId As String) As String
End Interface

Public Class CsvSettlementExporter
    Implements ISettlementExporter

    Public Function Export(merchantId As String) As String Implements ISettlementExporter.Export
        Return $"merchant_id,date,gross,fee,net{vbLf}{merchantId},{DateTime.UtcNow:yyyy-MM-dd},0.00,0.00,0.00"
    End Function
End Class

Public Interface IFraudScreen
    Function Screen(customId As String) As Boolean
End Interface

Public Class DefaultFraudScreen
    Implements IFraudScreen

    Public Function Screen(customId As String) As Boolean Implements IFraudScreen.Screen
        Return Not String.IsNullOrEmpty(customId)
    End Function
End Class

Public Interface ICheckoutTheme
    Function CssClass() As String
End Interface

Public Class DefaultCheckoutTheme
    Implements ICheckoutTheme

    Public Function CssClass() As String Implements ICheckoutTheme.CssClass
        Return "checkout-default"
    End Function
End Class

Public Interface ICurrencyConverter
    Function ConvertAmount(amount As Double, currency As String) As Double
End Interface

Public Class IdentityCurrencyConverter
    Implements ICurrencyConverter

    Public Function ConvertAmount(amount As Double, currency As String) As Double Implements ICurrencyConverter.ConvertAmount
        Return amount
    End Function
End Class

Public Class ReceiptFormatters

    Public Shared Function Create(receiptStyle As String) As IReceiptFormatter

        'CWE-470
        'SINK
        Dim instance = Activator.CreateInstance(Type.GetType(receiptStyle, True, True))
        Return TryCast(instance, IReceiptFormatter)

    End Function

End Class
