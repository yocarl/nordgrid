use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serialize};
use std::borrow::Cow;

/// What a document says about itself. This is all that sending and receiving store.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentSummary {
    pub doc_format: String,
    pub doc_type: String,
    pub doc_number: String,
    pub control_ref: String,
    pub sender_party: Option<String>,
    pub receiver_party: Option<String>,
    pub currency: Option<String>,
    pub total_amount: Option<String>,
    pub line_count: usize,
    pub summary_fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedSegment<'a> {
    pub tag: Cow<'a, str>,
    pub label: Cow<'a, str>,
    pub raw: Cow<'a, str>,
    pub summary: String,
}

/// A document opened for viewing. Segments and text are made one piece at a time, because
/// together they are many times larger than the document.
pub struct Document<'a> {
    pub summary: DocumentSummary,
    payload: Payload<'a>,
    layout: Layout,
}

enum Payload<'a> {
    Text(Cow<'a, str>),
    Binary(Cow<'a, [u8]>),
}

enum Layout {
    Edifact(Delimiters),
    X12(X12Delimiters),
    Xml,
    /// The text to show, or None for text that only looks like JSON.
    Json(Option<String>),
    Plain,
}

/// How much text is handed out at a time.
const PIECE: usize = 64 * 1024;

type Pieces<'a> = Box<dyn Iterator<Item = Cow<'a, str>> + Send + 'a>;

fn pieces(mut text: &str) -> Pieces<'_> {
    Box::new(std::iter::from_fn(move || {
        let mut end = text.len().min(PIECE);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let (piece, rest) = text.split_at(end);
        text = rest;
        (!piece.is_empty()).then_some(piece.into())
    }))
}

fn segment_lines<'a>(segments: impl Iterator<Item = &'a str> + Send + 'a, terminator: char) -> Pieces<'a> {
    Box::new(segments.enumerate().map(move |(i, seg)| format!("{}{}{}", if i > 0 { "\n" } else { "" }, seg, terminator).into()))
}

/// Reads only the summary of a document, without copying the document.
pub fn summarize(payload: &[u8], content_type: &str) -> DocumentSummary {
    Document::open(payload.into(), content_type).summary
}

/// The text without spaces and the byte order mark that some programs write first.
pub fn without_bom(text: &str) -> &str {
    text.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace())
}

impl<'a> Document<'a> {
    /// Inspects raw payload bytes and finds out what kind of EDI / XML / JSON / Text document they are.
    pub fn open(payload: Cow<'a, [u8]>, content_type: &str) -> Self {
        let text = match payload {
            Cow::Borrowed(b) => std::str::from_utf8(b).map(Cow::Borrowed).map_err(|_| Cow::Borrowed(b)),
            Cow::Owned(b) => String::from_utf8(b).map(Cow::Owned).map_err(|e| Cow::Owned(e.into_bytes())),
        };
        let text = match text {
            Ok(text) => text,
            Err(bytes) => {
                let mut summary = DocumentSummary::new("BINARY", content_type);
                summary.summary_fields = vec![("Bytes".into(), bytes.len().to_string())];
                return Document { summary, payload: Payload::Binary(bytes), layout: Layout::Plain };
            }
        };

        let trimmed = without_bom(&text);
        let (summary, layout) = if trimmed.starts_with("UNA") || trimmed.starts_with("UNB") {
            let delims = Delimiters::of(trimmed);
            (summarize_edifact(trimmed, delims), Layout::Edifact(delims))
        } else if trimmed.starts_with("ISA") && trimmed.len() > 105 {
            let delims = X12Delimiters::of(trimmed);
            (summarize_x12(trimmed, delims), Layout::X12(delims))
        } else if trimmed.starts_with('<') {
            (summarize_xml(trimmed), Layout::Xml)
        } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let pretty = pretty_json(trimmed);
            let mut summary = DocumentSummary::new("JSON", "JSON_DOC");
            summary.line_count = pretty.as_deref().unwrap_or(trimmed).lines().count();
            summary.summary_fields = vec![("Format".into(), "JSON".into())];
            (summary, Layout::Json(pretty))
        } else {
            let mut summary = DocumentSummary::new("TEXT", "PLAIN");
            summary.line_count = trimmed.lines().count();
            summary.summary_fields = vec![("Lines".into(), summary.line_count.to_string())];
            (summary, Layout::Plain)
        };
        Document { summary, payload: Payload::Text(text), layout }
    }

    pub fn payload_len(&self) -> usize {
        match &self.payload {
            Payload::Text(text) => text.len(),
            Payload::Binary(bytes) => bytes.len(),
        }
    }

    /// Every segment (EDI) or filled-in element (XML), decoded.
    pub fn segments(&self) -> Box<dyn Iterator<Item = DecodedSegment<'_>> + Send + '_> {
        let Payload::Text(text) = &self.payload else { return Box::new(std::iter::empty()) };
        let text = without_bom(&text);
        match self.layout {
            Layout::Edifact(delims) => Box::new(delims.segments(text).map(move |seg| decode_edifact(seg, delims))),
            Layout::X12(delims) => {
                let mut total = None;
                Box::new(delims.segments(text).map(move |seg| decode_x12(seg, delims, &mut total)))
            }
            Layout::Xml => {
                let mut fields = XmlFields::new(text);
                Box::new(std::iter::from_fn(move || fields.next().map(|el| fields.decode(&el))))
            }
            Layout::Json(_) | Layout::Plain => Box::new(std::iter::empty()),
        }
    }

    /// The document laid out for reading, in pieces that follow directly on each other.
    pub fn formatted_text(&self) -> Pieces<'_> {
        let text = match &self.payload {
            Payload::Text(text) => text,
            Payload::Binary(bytes) => return Box::new(std::iter::once(format!("<Binary payload: {} bytes>", bytes.len()).into())),
        };
        match &self.layout {
            Layout::Edifact(delims) => segment_lines(delims.segments(without_bom(&text)), delims.terminator),
            Layout::X12(delims) => segment_lines(delims.segments(without_bom(&text)), delims.terminator),
            Layout::Json(Some(pretty)) => pieces(pretty),
            Layout::Xml | Layout::Json(None) => pieces(without_bom(&text)),
            Layout::Plain => pieces(text),
        }
    }

    /// The document as it is, in pieces. Bytes that are not UTF-8 show as U+FFFD.
    pub fn raw_text(&self) -> Pieces<'_> {
        match &self.payload {
            Payload::Text(text) => pieces(text),
            Payload::Binary(bytes) => Box::new(bytes.utf8_chunks().flat_map(|chunk| {
                pieces(chunk.valid()).chain((!chunk.invalid().is_empty()).then_some("\u{FFFD}".into()))
            })),
        }
    }
}

impl DocumentSummary {
    fn new(doc_format: &str, doc_type: &str) -> Self {
        DocumentSummary {
            doc_format: doc_format.into(),
            doc_type: doc_type.into(),
            doc_number: "-".into(),
            control_ref: "-".into(),
            sender_party: None,
            receiver_party: None,
            currency: None,
            total_amount: None,
            line_count: 0,
            summary_fields: vec![],
        }
    }
}

#[derive(Clone, Copy)]
struct Delimiters {
    component: char,
    element: char,
    release: Option<char>,
    terminator: char,
}

impl Delimiters {
    fn of(input: &str) -> Self {
        let una: Vec<char> = input.chars().take(9).collect();
        if input.starts_with("UNA") && una.len() >= 9 {
            // Per ISO 9735, a space in UNA position 6 means NO release character
            let release = Some(una[6]).filter(|c| *c != ' ');
            Delimiters { component: una[3], element: una[4], release, terminator: una[8] }
        } else {
            Delimiters { component: ':', element: '+', release: Some('?'), terminator: '\'' }
        }
    }

    /// Splits on `delim`, except where the ISO 9735 release character (e.g. `?`) stands before it.
    fn split<'a>(self, text: &'a str, delim: char) -> impl Iterator<Item = &'a str> + Send + use<'a> {
        let mut escaped = false;
        text.split(move |ch| {
            if escaped {
                escaped = false;
                false
            } else if self.release == Some(ch) {
                escaped = true;
                false
            } else {
                ch == delim
            }
        })
    }

    fn segments<'a>(self, text: &'a str) -> impl Iterator<Item = &'a str> + Send + use<'a> {
        self.split(text, self.terminator).map(str::trim).filter(|seg| !seg.is_empty())
    }

    /// The elements of a segment, without their release characters.
    fn elements<'a>(self, seg: &'a str) -> impl Iterator<Item = Cow<'a, str>> + use<'a> {
        self.split(seg, self.element).map(move |part| match self.release {
            Some(release) if part.contains(release) => {
                let mut out = String::with_capacity(part.len());
                let mut chars = part.chars();
                while let Some(ch) = chars.next() {
                    out.extend(if ch == release { chars.next() } else { Some(ch) });
                }
                out.into()
            }
            _ => part.into(),
        })
    }
}

fn at<'a>(parts: &'a [Cow<str>], n: usize) -> &'a str {
    parts.get(n).map_or("", |p| p.as_ref())
}

fn summarize_edifact(input: &str, delims: Delimiters) -> DocumentSummary {
    let mut out = DocumentSummary::new("EDIFACT", "EDIFACT");
    for seg in delims.segments(input) {
        if seg.starts_with("UNA") {
            continue;
        }
        let mut elements = delims.elements(seg);
        let tag = elements.next().unwrap_or_default();
        match tag.as_ref() {
            "UNB" => {
                let parts: Vec<_> = elements.collect();
                let (s, r, c) = (at(&parts, 1), at(&parts, 2), at(&parts, 4));
                if !s.is_empty() { out.sender_party = Some(s.to_string()); }
                if !r.is_empty() { out.receiver_party = Some(r.to_string()); }
                if !c.is_empty() { out.control_ref = c.to_string(); }
            }
            "UNH" => {
                let msg = elements.nth(1).unwrap_or_default();
                out.doc_type = msg.split(delims.component).next().unwrap_or("EDIFACT").to_string();
            }
            "BGM" => out.doc_number = elements.nth(1).map_or("-".into(), Cow::into_owned),
            "CUX" => {
                let cur = elements.next().unwrap_or_default();
                if let Some(c) = cur.split(delims.component).nth(1).filter(|c| !c.is_empty()) {
                    out.currency = Some(c.to_string());
                }
            }
            "LIN" => out.line_count += 1,
            "MOA" => {
                let moa = elements.next().unwrap_or_default();
                let mut vals = moa.split(delims.component);
                if let (Some("9" | "86" | "79"), Some(amt)) = (vals.next(), vals.next()) {
                    out.total_amount = Some(amt.to_string());
                }
            }
            _ => {}
        }
    }

    let mut fields: Vec<(String, String)> = vec![
        ("Standard".into(), "UN/EDIFACT".into()),
        ("Message Type".into(), out.doc_type.clone()),
        ("Document #".into(), out.doc_number.clone()),
        ("Interchange Ref".into(), out.control_ref.clone()),
    ];
    if let Some(ref s) = out.sender_party { fields.push(("UNB Sender".into(), s.clone())); }
    if let Some(ref r) = out.receiver_party { fields.push(("UNB Receiver".into(), r.clone())); }
    if let Some(ref amt) = out.total_amount {
        fields.push(("Total Amount".into(), format!("{} {}", amt, out.currency.as_deref().unwrap_or("")).trim().to_string()));
    }
    fields.push(("Line Items".into(), out.line_count.to_string()));
    out.summary_fields = fields;
    out
}

fn decode_edifact(seg: &str, delims: Delimiters) -> DecodedSegment<'_> {
    if seg.starts_with("UNA") {
        return DecodedSegment {
            tag: "UNA".into(),
            label: "Service String Advice".into(),
            raw: seg.into(),
            summary: format!("Delimiters: elem='{}' comp='{}' term='{}'", delims.element, delims.component, delims.terminator),
        };
    }
    let mut parts: Vec<_> = delims.elements(seg).collect();
    let part = |n| at(&parts, n);
    let values = |n| part(n).replace(delims.component, " = ");
    let (label, summary) = match part(0) {
        "UNB" => ("Interchange Header", format!("From {} -> {} (Ctrl #{})", part(2), part(3), part(5))),
        "UNH" => ("Message Header", format!("Type {} (Ref {})", part(2), part(1))),
        "BGM" => ("Beginning of Message", format!("Document #{} (Code {})", if parts.len() > 2 { part(2) } else { "-" }, part(1))),
        "DTM" => ("Date / Time", values(1)),
        "NAD" => {
            let role = match part(1) {
                "BY" => "Buyer",
                "SU" => "Supplier",
                "DP" => "Delivery Party",
                "IV" => "Invoicee",
                qual => qual,
            };
            ("Name & Address", format!("{}: {} {}", role, part(2), part(4)).trim().to_string())
        }
        "CUX" => ("Currency", format!("Currency {}", part(1).split(delims.component).nth(1).unwrap_or(""))),
        "LIN" => ("Line Item", format!("Line #{} SKU {}", part(1), part(3))),
        "QTY" => ("Quantity", values(1)),
        "PRI" => ("Price Details", values(1)),
        "MOA" => ("Monetary Amount", values(1)),
        "UCI" => ("Interchange Response (CONTRL)", format!("Ref {} Status {}", part(1), part(4))),
        "UNT" => ("Message Trailer", format!("{} segments", part(1))),
        "UNZ" => ("Interchange Trailer", format!("{} messages (Ctrl #{})", part(1), part(2))),
        _ => ("Segment", parts[1..].join(" | ")),
    };
    DecodedSegment { tag: parts.swap_remove(0), label: label.into(), raw: seg.into(), summary }
}

#[derive(Clone, Copy)]
struct X12Delimiters {
    element: char,
    terminator: char,
}

impl X12Delimiters {
    fn of(input: &str) -> Self {
        X12Delimiters {
            element: input.chars().nth(3).unwrap_or('*'),
            terminator: input.chars().nth(105).unwrap_or('~'),
        }
    }

    fn segments<'a>(self, text: &'a str) -> impl Iterator<Item = &'a str> + Send + use<'a> {
        text.split(self.terminator).map(str::trim).filter(|seg| !seg.is_empty())
    }
}

/// TDS states the total in cents.
fn x12_total(cents: Option<&str>) -> Option<String> {
    cents?.parse::<f64>().ok().map(|v| format!("{:.2}", v / 100.0))
}

fn summarize_x12(input: &str, delims: X12Delimiters) -> DocumentSummary {
    let mut out = DocumentSummary { currency: Some("USD".into()), ..DocumentSummary::new("X12", "X12") };
    for seg in delims.segments(input) {
        let mut elements = seg.split(delims.element);
        match elements.next().unwrap_or("") {
            "ISA" => {
                let parts: Vec<&str> = elements.collect();
                let part = |n: usize| parts.get(n).map(|s| s.trim().to_string());
                out.sender_party = part(5);
                out.receiver_party = part(7);
                out.control_ref = part(12).unwrap_or_else(|| "-".into());
            }
            "ST" => out.doc_type = format!("X12-{}", elements.next().unwrap_or("")),
            "BEG" => out.doc_number = elements.nth(2).unwrap_or("-").to_string(),
            "BIG" => out.doc_number = elements.nth(1).unwrap_or("-").to_string(),
            "PO1" | "IT1" => out.line_count += 1,
            "TDS" => out.total_amount = x12_total(elements.next()).or(out.total_amount),
            _ => {}
        }
    }

    out.summary_fields = vec![
        ("Standard".into(), "ANSI X12".into()),
        ("Transaction Set".into(), out.doc_type.clone()),
        ("Document #".into(), out.doc_number.clone()),
        ("ISA Control #".into(), out.control_ref.clone()),
        ("Line Items".into(), out.line_count.to_string()),
    ];
    if let Some(ref amt) = out.total_amount { out.summary_fields.push(("Total".into(), amt.clone())); }
    out
}

/// `total` is the last total seen: a TDS segment that cannot be read shows the one before it.
fn decode_x12<'a>(seg: &'a str, delims: X12Delimiters, total: &mut Option<String>) -> DecodedSegment<'a> {
    let parts: Vec<&str> = seg.split(delims.element).collect();
    let part = |n: usize| parts.get(n).copied().unwrap_or("");
    let (label, summary) = match parts[0] {
        "ISA" => ("Interchange Control Header", format!("From {} -> {} (ISA13={})", part(6).trim(), part(8).trim(), parts.get(13).map_or("-", |s| s.trim()))),
        "GS" => ("Functional Group", format!("Group {} ({} -> {})", part(1), part(2), part(3))),
        "ST" => ("Transaction Set Header", format!("Set {} Control #{}", part(1), part(2))),
        "BEG" => ("Purchase Order (850)", format!("PO #{} Date {}", parts.get(3).unwrap_or(&"-"), part(5))),
        "BIG" => ("Invoice Header (810)", format!("Invoice #{} Date {}", parts.get(2).unwrap_or(&"-"), part(1))),
        "PO1" | "IT1" => ("Line Item", format!("Line #{} Qty {} Price {}", part(1), part(2), part(4))),
        "TDS" => {
            *total = x12_total(parts.get(1).copied()).or(total.take());
            ("Total Monetary Value", format!("Amount {}", total.as_deref().unwrap_or("")))
        }
        "SE" => ("Transaction Set Trailer", format!("{} segments", part(1))),
        "IEA" => ("Interchange Trailer", format!("{} groups (ISA13={})", part(1), part(2))),
        _ => ("Segment", parts[1..].join(" | ")),
    };
    DecodedSegment { tag: parts[0].into(), label: label.into(), raw: seg.into(), summary }
}

/// An XML element still open while reading: its qualified name, attributes and text.
struct XmlElement {
    qname: String,
    /// Where the local name starts in `qname`.
    local: usize,
    attrs: Vec<(String, String)>,
    text: String,
}

impl XmlElement {
    fn open(e: &quick_xml::events::BytesStart) -> Self {
        let qname = e.name().as_ref().to_string();
        let attrs = e
            .attributes()
            .flatten()
            .map(|a| (a.key.as_ref().to_string(), a.normalized_value(quick_xml::XmlVersion::Implicit1_0).map(|v| v.to_string()).unwrap_or_default()))
            .filter(|(k, _)| k != "xmlns" && !k.starts_with("xmlns:"))
            .collect();
        let local = qname.rfind(':').map_or(0, |i| i + 1);
        XmlElement { qname, local, attrs, text: String::new() }
    }

    fn local(&self) -> &str {
        &self.qname[self.local..]
    }

    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    fn unit(&self) -> Option<&str> {
        self.attr("currencyID").or(self.attr("AmountCurrencyIdentifier")).or(self.attr("unitCode")).or(self.attr("QuantityUnitCode"))
    }
}

fn is_xml_line(local: &str) -> bool {
    matches!(local, "InvoiceLine" | "OrderLine" | "CreditNoteLine" | "DespatchLine" | "InvoiceRow" | "LineItem")
}

/// The business role an ancestor element gives to the fields inside it (e.g. "Supplier", "Line 2").
fn xml_context(local: &str, line_no: usize) -> Option<String> {
    let ctx = match local {
        "AccountingSupplierParty" | "SellerSupplierParty" | "SellerPartyDetails" => "Supplier",
        "AccountingCustomerParty" | "BuyerCustomerParty" | "BuyerPartyDetails" => "Customer",
        "PayeeParty" => "Payee",
        "TaxRepresentativeParty" => "Tax representative",
        "Delivery" | "DeliveryParty" | "DeliveryDetails" | "DeliveryCustomerParty" => "Delivery",
        "DespatchSupplierParty" => "Despatcher",
        "LegalMonetaryTotal" | "AnticipatedMonetaryTotal" => "Totals",
        "TaxTotal" | "TaxSubtotal" => "Tax",
        "PaymentMeans" | "PaymentTerms" | "EpiDetails" => "Payment",
        "OrderReference" => "Order reference",
        "BillingReference" => "Billing reference",
        "ContractDocumentReference" => "Contract",
        "AdditionalDocumentReference" => "Attachment",
        "InvoiceDetails" => "Invoice",
        l if is_xml_line(l) => return Some(format!("Line {}", line_no)),
        _ => return None,
    };
    Some(ctx.to_string())
}

/// Plain-English name for a UBL / Finvoice element; unknown names are split from CamelCase.
fn xml_label(local: &str, parent: &str) -> String {
    let known = match (local, parent) {
        ("Name", "Item") => "Item name",
        ("ID", "SellersItemIdentification") => "Seller item ID",
        ("ID", "StandardItemIdentification") => "Item GTIN",
        ("ID", "PartyIdentification") => "Party ID",
        ("CompanyID", "PartyLegalEntity") => "Company ID",
        ("CompanyID", "PartyTaxScheme") => "VAT number",
        ("RegistrationName", _) => "Legal name",
        ("Name", _) => "Name",
        ("ID", _) => "Identifier",
        ("CustomizationID", _) => "Specification",
        ("ProfileID", _) => "Business process",
        ("IssueDate", _) => "Issue date",
        ("DueDate", _) => "Due date",
        ("InvoiceTypeCode", _) => "Invoice type",
        ("DocumentCurrencyCode", _) | ("InvoiceCurrencyCode", _) => "Currency",
        ("BuyerReference", _) => "Buyer reference",
        ("EndpointID", _) | ("ElectronicAddress", _) => "Electronic address",
        ("StreetName", _) => "Street",
        ("CityName", _) => "City",
        ("PostalZone", _) => "Postal code",
        ("IdentificationCode", "Country") => "Country",
        ("TaxAmount", _) => "Tax amount",
        ("TaxableAmount", _) => "Taxable amount",
        ("Percent", _) => "Tax rate %",
        ("LineExtensionAmount", _) => "Net amount",
        ("TaxExclusiveAmount", _) => "Total excl. tax",
        ("TaxInclusiveAmount", _) => "Total incl. tax",
        ("PayableAmount", _) => "Amount due",
        ("InvoicedQuantity", _) | ("OrderedQuantity", _) | ("Quantity", _) | ("DeliveredQuantity", _) => "Quantity",
        ("PriceAmount", _) | ("UnitPriceAmount", _) => "Unit price",
        ("PaymentMeansCode", _) => "Payment method",
        ("PaymentID", _) => "Payment reference",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_string();
    }
    let mut out = String::new();
    let mut prev_lower = false;
    for ch in local.chars() {
        if ch.is_uppercase() && prev_lower {
            out.push(' ');
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
        prev_lower = ch.is_lowercase() || ch.is_ascii_digit();
    }
    out
}

/// Walks through an XML document and stops at every element that has text of its own.
struct XmlFields<'a> {
    reader: quick_xml::Reader<&'a [u8]>,
    /// The elements around the current one, outermost first.
    stack: Vec<XmlElement>,
    root_tag: String,
    line_count: usize,
}

impl<'a> XmlFields<'a> {
    fn new(input: &'a str) -> Self {
        let reader = quick_xml::Reader::from_str(input);
        XmlFields { reader, stack: Vec::new(), root_tag: String::new(), line_count: 0 }
    }

    /// The next element with text, which is no longer on the stack.
    fn next(&mut self) -> Option<XmlElement> {
        use quick_xml::events::Event;
        loop {
            match self.reader.read_event() {
                Ok(Event::Start(e)) => {
                    let el = XmlElement::open(&e);
                    if self.root_tag.is_empty() {
                        self.root_tag = el.local().to_string();
                    }
                    if is_xml_line(el.local()) {
                        self.line_count += 1;
                    }
                    self.stack.push(el);
                }
                Ok(Event::Text(e)) => {
                    if let Some(top) = self.stack.last_mut() {
                        top.text.push_str(&e.xml10_content());
                    }
                }
                // `&amp;` and the like arrive on their own, between two pieces of text.
                Ok(Event::GeneralRef(e)) => {
                    if let Some(top) = self.stack.last_mut() {
                        match e.resolve_char_ref() {
                            Ok(Some(c)) => top.text.push(c),
                            _ => top.text.push_str(quick_xml::escape::resolve_predefined_entity(&e).unwrap_or_default()),
                        }
                    }
                }
                Ok(Event::CData(e)) => {
                    if let Some(top) = self.stack.last_mut() {
                        top.text.push_str(&e);
                    }
                }
                Ok(Event::End(_)) => {
                    if let Some(el) = self.stack.pop().filter(|el| !el.text.trim().is_empty()) {
                        return Some(el);
                    }
                }
                Ok(Event::Eof) | Err(_) => return None,
                _ => {}
            }
        }
    }

    fn context(&self) -> Option<String> {
        self.stack.iter().rev().find_map(|a| xml_context(a.local(), self.line_count))
    }

    fn decode(&self, el: &XmlElement) -> DecodedSegment<'static> {
        let val = el.text.trim();
        let label = xml_label(el.local(), self.stack.last().map_or("", |p| p.local()));
        let summary = match (el.local(), val) {
            ("InvoiceTypeCode", "380") => "380 · Commercial invoice".to_string(),
            ("InvoiceTypeCode", "381") => "381 · Credit note".to_string(),
            _ => match (el.unit(), el.attr("schemeID")) {
                (Some(u), _) => format!("{} {}", val, u),
                (None, Some(s)) => format!("{} (scheme {})", val, s),
                _ => val.to_string(),
            },
        };
        let mut raw = String::with_capacity(2 * el.qname.len() + val.len() + 48);
        raw.extend(["<", &el.qname]);
        for (k, v) in &el.attrs {
            raw.extend([" ", k, "=\"", v, "\""]);
        }
        raw.extend([">", val, "</", &el.qname, ">"]);
        DecodedSegment {
            tag: el.local().to_string().into(),
            label: match self.context() {
                Some(c) => format!("{} · {}", c, label),
                None => label,
            }
            .into(),
            raw: raw.into(),
            summary,
        }
    }
}

fn summarize_xml(input: &str) -> DocumentSummary {
    let doc_format = if input.contains("Finvoice") {
        "FINVOICE"
    } else if input.contains("oasis:names:specification:ubl") || input.contains("peppol") {
        "UBL / PEPPOL"
    } else {
        "XML"
    };
    let mut out = DocumentSummary::new(doc_format, "XML");
    let mut supplier_party = None;
    let mut customer_party = None;
    let mut fields = XmlFields::new(input);
    while let Some(el) = fields.next() {
        let val = el.text.trim();
        match el.local() {
            "ID" if fields.stack.len() == 1 && out.doc_number == "-" => out.doc_number = val.to_string(),
            "InvoiceNumber" | "OrderNumber" | "DespatchAdviceNumber" if out.doc_number == "-" => out.doc_number = val.to_string(),
            "DocumentCurrencyCode" | "InvoiceCurrencyCode" => out.currency = Some(val.to_string()),
            "PayableAmount" | "InvoiceTotalVatIncludedAmount" => {
                out.total_amount = Some(val.to_string());
                if out.currency.is_none() {
                    out.currency = el.unit().map(str::to_string);
                }
            }
            "EndpointID" | "ElectronicAddress" | "SellerPartyIdentifier" | "BuyerPartyIdentifier" => match fields.context().as_deref() {
                Some("Supplier") if supplier_party.is_none() => supplier_party = Some(val.to_string()),
                Some("Customer") if customer_party.is_none() => customer_party = Some(val.to_string()),
                _ => {}
            },
            _ => {}
        }
    }

    // An order travels buyer → seller; invoices and most other documents travel seller → buyer.
    (out.sender_party, out.receiver_party) = if fields.root_tag == "Order" {
        (customer_party, supplier_party)
    } else {
        (supplier_party, customer_party)
    };
    out.line_count = fields.line_count;

    out.summary_fields = vec![
        ("Format".into(), out.doc_format.clone()),
        ("Root Element".into(), fields.root_tag.clone()),
        ("Document #".into(), out.doc_number.clone()),
    ];
    if let Some(ref amt) = out.total_amount {
        out.summary_fields.push(("Total".into(), format!("{} {}", amt, out.currency.as_deref().unwrap_or("")).trim().to_string()));
    }
    out.summary_fields.push(("Lines".into(), out.line_count.to_string()));
    if !fields.root_tag.is_empty() { out.doc_type = fields.root_tag; }
    out
}

/// The JSON document indented and with sorted keys, or None when it is not valid JSON.
/// Writes straight to the text: a tree of `serde_json::Value` takes many times the document.
pub fn pretty_json(input: &str) -> Option<String> {
    let mut out = Vec::with_capacity(input.len());
    let mut de = serde_json::Deserializer::from_str(input);
    PrettyJson { out: &mut out, depth: 0 }.deserialize(&mut de).ok()?;
    de.end().ok()?;
    String::from_utf8(out).ok()
}

struct PrettyJson<'o> {
    out: &'o mut Vec<u8>,
    depth: usize,
}

impl PrettyJson<'_> {
    fn scalar<E: serde::de::Error>(self, value: impl Serialize) -> Result<(), E> {
        serde_json::to_writer(self.out, &value).map_err(E::custom)
    }

    fn new_line(&mut self, depth: usize) {
        self.out.push(b'\n');
        self.out.extend(std::iter::repeat_n(b"  ", depth).flatten());
    }

    fn child(&mut self) -> PrettyJson<'_> {
        PrettyJson { out: self.out, depth: self.depth + 1 }
    }
}

impl<'de> DeserializeSeed<'de> for PrettyJson<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PrettyJson<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<(), E> { self.scalar(v) }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<(), E> { self.scalar(v) }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<(), E> { self.scalar(v) }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<(), E> { self.scalar(v) }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<(), E> { self.scalar(v) }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> { self.scalar(()) }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        let depth = self.depth;
        self.out.push(b'[');
        let start = self.out.len();
        loop {
            let before = self.out.len();
            if before > start { self.out.push(b','); }
            self.new_line(depth + 1);
            if seq.next_element_seed(self.child())?.is_none() {
                self.out.truncate(before);
                break;
            }
        }
        if self.out.len() > start { self.new_line(depth); }
        self.out.push(b']');
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        let depth = self.depth;
        self.out.push(b'{');
        let start = self.out.len();
        // Where each member stands in the text, from its line break to the end of its value.
        let mut members: Vec<(String, std::ops::Range<usize>)> = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            let from = self.out.len();
            self.new_line(depth + 1);
            self.child().scalar::<A::Error>(&key)?;
            self.out.extend(b": ");
            map.next_value_seed(self.child())?;
            members.push((key, from..self.out.len()));
            self.out.push(b',');
        }
        if !members.is_sorted_by(|a, b| a.0 < b.0) {
            // Of members with the same name, the last one counts.
            let text = self.out.split_off(start);
            members.sort_by(|a, b| a.0.cmp(&b.0));
            for (i, (key, at)) in members.iter().enumerate() {
                if members.get(i + 1).is_none_or(|next| next.0 != *key) {
                    self.out.extend_from_slice(&text[at.start - start..at.end - start]);
                    self.out.push(b',');
                }
            }
        }
        if !members.is_empty() {
            self.out.pop();
            self.new_line(depth);
        }
        self.out.push(b'}');
        Ok(())
    }
}

/// Generate a valid EDIFACT CONTRL functional acknowledgement for an inbound EDIFACT interchange.
pub fn generate_edifact_contrl(parsed: &DocumentSummary) -> String {
    let sanitize = |s: &str, allow_colon: bool| -> String {
        s.chars()
            .filter(|&c| {
                !matches!(c, '+' | '\'' | '?' | '\r' | '\n')
                    && !c.is_control()
                    && (allow_colon || c != ':')
            })
            .take(35)
            .collect()
    };
    let now = chrono::Utc::now();
    let dt = now.format("%y%m%d:%H%M").to_string();
    let sender = sanitize(parsed.receiver_party.as_deref().unwrap_or("NORDGRID:14"), true);
    let receiver = sanitize(parsed.sender_party.as_deref().unwrap_or("PARTNER:14"), true);
    let ctrl = sanitize(&parsed.control_ref, false);
    let sender = if sender.is_empty() { "NORDGRID:14".into() } else { sender };
    let receiver = if receiver.is_empty() { "PARTNER:14".into() } else { receiver };
    let ctrl = if ctrl.is_empty() { "0".into() } else { ctrl };
    format!(
        "UNA:+.? '\nUNB+UNOC:3+{}+{}+{}+CTRL{}'\nUNH+1+CONTRL:D:96A:UN:EAN002'\nUCI+{}+{}+{}+7'\nUNT+3+1'\nUNZ+1+CTRL{}'\n",
        sender, receiver, dt, ctrl, ctrl, receiver, sender, ctrl
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
  xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
  xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0</cbc:CustomizationID>
  <cbc:ID>INV-1</cbc:ID>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>SEK</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty><cac:Party><cbc:EndpointID schemeID="0007">5567890123</cbc:EndpointID>
    <cac:PartyName><cbc:Name>Nordgrid AB</cbc:Name></cac:PartyName></cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party><cbc:EndpointID schemeID="0007">5560001234</cbc:EndpointID>
    <cac:PartyName><cbc:Name>Elkjøp Nordic AS</cbc:Name></cac:PartyName></cac:Party></cac:AccountingCustomerParty>
  <cac:LegalMonetaryTotal><cbc:PayableAmount currencyID="SEK">12500.00</cbc:PayableAmount></cac:LegalMonetaryTotal>
  <cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:InvoicedQuantity unitCode="EA">40</cbc:InvoicedQuantity>
    <cac:Item><cbc:Name>Edge router NG-40</cbc:Name></cac:Item></cac:InvoiceLine>
</Invoice>"#;

    #[test]
    fn ubl_invoice_decodes_every_field_with_context() {
        let doc = Document::open(UBL.as_bytes().into(), "application/xml");
        let (p, segments) = (&doc.summary, doc.segments().collect::<Vec<_>>());
        assert_eq!(p.doc_format, "UBL / PEPPOL");
        assert_eq!(p.doc_type, "Invoice");
        assert_eq!(p.doc_number, "INV-1");
        assert_eq!(p.currency.as_deref(), Some("SEK"));
        assert_eq!(p.total_amount.as_deref(), Some("12500.00"));
        assert_eq!(p.sender_party.as_deref(), Some("5567890123"));
        assert_eq!(p.receiver_party.as_deref(), Some("5560001234"));
        assert_eq!(p.line_count, 1);

        let seg = |label: &str| segments.iter().find(|s| s.label == label).unwrap_or_else(|| panic!("no segment {label}"));
        assert_eq!(seg("Supplier · Name").summary, "Nordgrid AB");
        assert_eq!(seg("Customer · Name").summary, "Elkjøp Nordic AS");
        assert_eq!(seg("Totals · Amount due").summary, "12500.00 SEK");
        assert_eq!(seg("Line 1 · Quantity").summary, "40 EA");
        assert_eq!(seg("Line 1 · Item name").summary, "Edge router NG-40");
        assert_eq!(seg("Invoice type").summary, "380 · Commercial invoice");
        assert_eq!(seg("Supplier · Electronic address").raw, r#"<cbc:EndpointID schemeID="0007">5567890123</cbc:EndpointID>"#);
        assert_eq!(segments.len(), 12);
    }

    #[test]
    fn edifact_respects_release_escape_character() {
        let edi = "UNA:+.? '\nUNB+UNOC:3+A:14+B:14+261221:1945+1'\nUNH+1+ORDERS:D:96A:UN'\nNAD+BY+123::9++O?'CONNOR TRADING AB'\nUNT+3+1'\nUNZ+1+1'\n";
        let doc = Document::open(edi.as_bytes().into(), "application/EDIFACT");
        let p = &doc.summary;
        assert_eq!(p.doc_format, "EDIFACT");
        assert_eq!(p.doc_type, "ORDERS");
        let nad = doc.segments().find(|s| s.tag == "NAD").unwrap();
        assert!(nad.raw.contains("O?'CONNOR TRADING AB"));

        // Escaped element separator (?+) must not split NAD fields, and UNA space = no release char
        let edi2 = "UNA:+.? '\nUNB+UNOC:3+A:14+B:14+261221:1945+99'\nUNH+1+ORDERS:D:96A:UN'\nNAD+BY+123::9++AT?+T NORDIC'\nUNT+3+1'\nUNZ+1+99'\n";
        let doc2 = Document::open(edi2.as_bytes().into(), "application/EDIFACT");
        let nad2 = doc2.segments().find(|s| s.tag == "NAD").unwrap();
        assert!(nad2.summary.contains("AT+T NORDIC"));

        // UNA position 6 = space -> no release char, so trailing space before ' terminates segment normally
        let edi_norel = "UNA:+.  '\nUNB+UNOC:3+A +B +261221:1945+7'\nUNH+1+INVOIC:D:96A:UN'\nUNT+2+1'\nUNZ+1+7'\n";
        let p3 = summarize(edi_norel.as_bytes(), "application/EDIFACT");
        assert_eq!(p3.doc_type, "INVOIC");

        // CONTRL generator sanitizes delimiter injection in control_ref / parties
        let mut malicious = p3.clone();
        malicious.control_ref = "1'UNZ+9+EVIL".into();
        let contrl = generate_edifact_contrl(&malicious);
        assert!(!contrl.contains("1'UNZ+9+EVIL"));
    }

    fn text(pieces: Pieces) -> String {
        pieces.collect()
    }

    #[test]
    fn edifact_keeps_escapes_custom_delimiters_and_trailing_segments() {
        let edi = b" \nUNA|*.\\ ~\r\nUNB*UNOC|3*A\\*B*C*260101|1200*77~UNH*1*INVOIC|D~BGM*380*F\\~1~LIN*1**5|EN~MOA*9|10.5\\|0~FTX*a\\~b**c\\\\~MOA*86|7";
        let doc = Document::open(edi.as_slice().into(), "");
        let s = &doc.summary;
        assert_eq!((s.doc_type.as_str(), s.doc_number.as_str(), s.control_ref.as_str(), s.line_count), ("INVOIC", "F~1", "77", 1));
        assert_eq!((s.sender_party.as_deref(), s.receiver_party.as_deref(), s.total_amount.as_deref()), (Some("A*B"), Some("C"), Some("7")));
        let segs: Vec<_> = doc.segments().map(|s| (s.raw.to_string(), s.summary)).collect();
        assert_eq!(segs[0], ("UNA|*.\\".to_string(), "Delimiters: elem='*' comp='|' term='~'".to_string()));
        assert_eq!(segs[1].1, "From A*B -> C (Ctrl #77)");
        assert_eq!(segs.last().unwrap().1, "86 = 7");
        assert!(text(doc.formatted_text()).ends_with("\nFTX*a\\~b**c\\\\~\nMOA*86|7~"));
        assert_eq!(text(doc.raw_text()).as_bytes(), edi);
    }

    #[test]
    fn x12_reads_totals_and_items() {
        let isa = "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *260101*1200*U*00401*000000123*0*P*>~";
        let edi = format!("{isa}\nST*810*1~BIG*20260101*INV-9~IT1*1*5*EA*2.50~TDS*1250~TDS*x~IEA*1*000000123");
        let doc = Document::open(edi.as_bytes().into(), "");
        let s = &doc.summary;
        assert_eq!((s.doc_type.as_str(), s.doc_number.as_str(), s.control_ref.as_str()), ("X12-810", "INV-9", "000000123"));
        assert_eq!((s.sender_party.as_deref(), s.total_amount.as_deref(), s.line_count), (Some("SENDER"), Some("12.50"), 1));
        // A total that cannot be read leaves the one before it.
        assert_eq!(doc.segments().filter(|s| s.tag == "TDS").map(|s| s.summary).collect::<Vec<_>>(), ["Amount 12.50", "Amount 12.50"]);
    }

    #[test]
    fn json_is_laid_out_like_a_parsed_value() {
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        for json in [r#"{"b":[1,{},[],-0,1e2,"å\n"],"a":{"z":null,"c":true},"b":[2]}"#, "[]", "{}", r#"[{"a":1,"a":2}]"#, "{\"a\":1e999}", "{} x", "[1,]", &deep] {
            let value = serde_json::from_str::<serde_json::Value>(json).ok();
            assert_eq!(pretty_json(json), value.map(|v| serde_json::to_string_pretty(&v).unwrap()), "{json}");
        }
        let broken = Document::open(b"  {\"a\":".as_slice().into(), "");
        assert_eq!((broken.summary.doc_format.as_str(), broken.summary.line_count, text(broken.formatted_text())), ("JSON", 1, "{\"a\":".into()));
        assert_eq!(broken.segments().count(), 0);
    }

    #[test]
    fn empty_broken_and_binary_documents_open() {
        for (bytes, format, kind) in [(&b""[..], "TEXT", "PLAIN"), (b"UNA", "EDIFACT", "EDIFACT"), (b"UNB", "EDIFACT", "EDIFACT"), (b"ISA*", "TEXT", "PLAIN"), (b"<", "XML", "XML"), (b"UNB+\xe5'", "BINARY", "x/y")] {
            let doc = Document::open(bytes.into(), "x/y");
            assert_eq!((doc.summary.doc_format.as_str(), doc.summary.doc_type.as_str()), (format, kind));
            assert_eq!(text(doc.raw_text()), String::from_utf8_lossy(bytes));
            doc.segments().for_each(drop);
        }
    }

    #[test]
    fn long_text_comes_in_pieces_without_breaking_characters() {
        let long = "å€".repeat(PIECE);
        let doc = Document::open(long.as_bytes().into(), "");
        assert!(doc.raw_text().all(|p| p.len() <= PIECE));
        assert_eq!(text(doc.raw_text()), long);
        assert_eq!(text(doc.formatted_text()), long);
    }

    #[test]
    fn xml_text_keeps_its_escaped_characters_and_the_spaces_around_them() {
        let mut fields = XmlFields::new("<a:Name x=\"1 &lt; 2\">\n  Ek &amp; Lund &#197;B <![CDATA[<x>]]>\n</a:Name>");
        let el = fields.next().unwrap();
        assert_eq!(el.text.trim(), "Ek & Lund ÅB <x>");
        assert_eq!(el.attrs, [("x".to_string(), "1 < 2".to_string())]);
    }
}
