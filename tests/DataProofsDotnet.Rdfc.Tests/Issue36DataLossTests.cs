using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using DataProofsDotnet.Tests.Shared;
using FluentAssertions;
using NetCrypto;
using Newtonsoft.Json.Linq;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// Issue #36: RDFC canonicalization fails closed when JSON-LD processing would drop part of the
/// input or respell one of its IRIs. dotNetRDF on its own drops undefined terms and every IRI it
/// does not consider well formed (some without a warning even in safe mode), and prints IRIs
/// normalized. Whatever it dropped or respelled was not signed, so each tamper case below verified
/// before the fix. VC Data Integrity 1.0 §2.4.3 requires an error (<c>DATA_LOSS_DETECTION_ERROR</c>).
/// </summary>
public sealed class Issue36DataLossTests
{
    private const string V1 = "https://www.w3.org/2018/credentials/v1";
    private const string V2 = "https://www.w3.org/ns/credentials/v2";
    private const string UndefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2";

    // The canonicalizer's message phrases, asserted literally so a changed meaning fails here.
    private const string UndefinedTerm = "uses a term that its @context does not define";
    private const string MalformedIri = "has an IRI that is not a well-formed absolute IRI";
    private const string MalformedLanguageTag = "has a language tag that is not well-formed";
    private const string BlankNodeProperty = "uses a blank node as a property, which RDF cannot carry";
    private const string Direction = "uses @direction on a value that is not a string, which the canonical form does not carry";
    private const string Index = "uses @index, which the canonical form does not carry";
    private const string RespelledIri = "has an IRI that the canonical form would spell differently";
    private const string IgnoredContent = "has content that JSON-LD processing ignores";
    private const string Base = "resolves a relative IRI against @base, which the canonical form would respell";
    private const string MergedTerms = "has distinct terms that the canonical form would merge into one";
    private const string NonFiniteNumber = "has a number too large for a double, which the canonical form cannot carry";
    private const string UnpairedSurrogate = "has an unpaired UTF-16 surrogate, which UTF-8 cannot carry";

    private static readonly RdfcDocumentCanonicalizer Canonicalizer = new();

    /// <summary>A credential over <paramref name="contexts"/> whose own terms are all defined, plus <paramref name="members"/>.</summary>
    private static string Vc(string members, string contexts = "\"" + V2 + "\"")
        => "{\"@context\":[" + contexts + "],\"id\":\"urn:uuid:36363636-0000-4000-8000-000000000036\","
            + "\"type\":\"VerifiableCredential\",\"issuer\":\"did:example:issuer\"," + members + "}";

    private static string Subject(string members) => "\"credentialSubject\":{\"id\":\"did:example:alice\"," + members + "}";

    /// <summary>The credentials/v2 context followed by an inline context object.</summary>
    private static string V2With(string inlineContext) => "\"" + V2 + "\"," + inlineContext;

    private static readonly string WithUndefinedTerms = "\"" + V2 + "\",\"" + UndefinedTerms + "\"";

    // Built at run time from code points, so no tool can decode an escape into the source.
    private static readonly string Grinning = char.ConvertFromUtf32(0x1F600);
    private static readonly string Decomposed = "e" + (char)0x0301;

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static string Canonical(string json) => Encoding.UTF8.GetString(Canonicalizer.CanonicalizeJsonLd(Parse(json)));

    // ------------------------------------------------------------------ the canonicalizer

    public static TheoryData<string, string, string, string> LossyDocuments() => new()
    {
        // case, document, the message's phrase, input text the message must not quote (FR-23)
        { "undefined term, credentials/v2", Vc(Subject("\"clearanceLevel\":\"admin\"")), UndefinedTerm, "clearanceLevel" },
        { "undefined term, credentials/v1", "{\"@context\":\"" + V1 + "\",\"id\":\"urn:uuid:1\",\"type\":\"VerifiableCredential\",\"clearanceLevel\":\"admin\"}", UndefinedTerm, "clearanceLevel" },
        { "keyword-like member", Vc(Subject("\"@clearance\":\"admin\"")), IgnoredContent, "@clearance" },
        { "credential id with brackets", Vc(Subject("\"name\":\"n\"")).Replace("000000000036", "000000000036[0]"), MalformedIri, "[0]" },
        { "subject id with brackets", Vc("\"credentialSubject\":{\"id\":\"urn:uuid:subject[0]\",\"name\":\"n\"}"), MalformedIri, "subject[0]" },
        { "subject id with a bracketed query", Vc("\"credentialSubject\":{\"id\":\"https://e.example/users?filter[id]=alice\",\"name\":\"n\"}"), MalformedIri, "filter" },
        { "subject id with a second #", Vc("\"credentialSubject\":{\"id\":\"did:example:alice#key#extra\",\"name\":\"n\"}"), MalformedIri, "#extra" },
        { "relative subject id", Vc("\"credentialSubject\":{\"id\":\"alice\",\"name\":\"n\"}"), MalformedIri, "alice" },
        { "subject id with a space", Vc("\"credentialSubject\":{\"id\":\"did:example:al ice\",\"name\":\"n\"}"), MalformedIri, "al ice" },
        { "issuer with a bracketed query", Vc(Subject("\"name\":\"n\"")).Replace("did:example:issuer", "https://e.example/issuers?filter[id]=1"), MalformedIri, "issuers" },
        { "type with brackets", Vc(Subject("\"name\":\"n\"")).Replace("\"type\":\"VerifiableCredential\"", "\"type\":[\"VerifiableCredential\",\"Admin[0]Credential\"]"), MalformedIri, "Admin" },
        { "injected node with a malformed id", Vc("\"credentialSubject\":[{\"id\":\"did:example:alice\",\"name\":\"A\"},{\"id\":\"did:example:mallory[0]\",\"name\":\"M\"}]"), MalformedIri, "mallory" },
        { "property IRI with brackets", Vc(Subject("\"https://e.example/vocab#clearance[0]\":\"admin\"")), MalformedIri, "clearance" },
        { "term mapped to a malformed IRI", Vc(Subject("\"clearance\":\"admin\""), V2With("{\"clearance\":\"https://e.example/vocab#clearance#x\"}")), MalformedIri, "#x" },
        { "non-BMP term under undefined-terms", Vc(Subject("\"" + Grinning + "\":\"x\""), WithUndefinedTerms), MalformedIri, Grinning },
        { "blank node as a property", Vc(Subject("\"_:clearance\":\"admin\"")), BlankNodeProperty, "clearance" },
        { "named graph with a malformed name", Vc(Subject("\"name\":\"n\"") + ",\"@included\":[{\"@id\":\"urn:graph[0]\",\"@graph\":[{\"@id\":\"urn:uuid:inner\",\"name\":\"n\"}]}]"), MalformedIri, "graph" },
        { "list member with brackets", Vc(Subject("\"steps\":[\"urn:step:1\",\"urn:step[2]\"]"), V2With("{\"steps\":{\"@id\":\"https://e.example/vocab#steps\",\"@type\":\"@id\",\"@container\":\"@list\"}}")), MalformedIri, "step[2]" },
        // A string's direction is carried in its i18n datatype (issue #40, Issue40DirectionTests); a
        // number's is dropped without a warning, since the number becomes an XSD literal first.
        { "@direction on a number", Vc(Subject("\"name\":{\"@value\":7,\"@direction\":\"rtl\"}")), Direction, "rtl" },
        { "malformed language tag", Vc(Subject("\"name\":{\"@value\":\"x\",\"@language\":\"not a tag\"}")), MalformedLanguageTag, "not a tag" },
        // Expansion drops a set object's @index without a warning, so it never reached the audit (PR #37
        // re-review 5686538504); aliases of either keyword count.
        { "@index on a set object", Vc(Subject("\"name\":{\"@set\":[\"Alice\"],\"@index\":\"admin\"}")), Index, "admin" },
        { "@index on a set object, both keywords aliased", Vc(Subject("\"name\":{\"set\":[\"Alice\"],\"idx\":\"admin\"}"), V2With("{\"set\":\"@set\",\"idx\":\"@index\"}")), Index, "admin" },
        { "@index on a set under @reverse", Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"@set\":[{\"id\":\"did:example:bob\"}],\"@index\":\"admin\"}}}"), Index, "admin" },
        { "@index on a set at the root", "{\"@context\":{\"name\":\"https://schema.org/name\"},\"@set\":[{\"@id\":\"urn:a\",\"name\":\"A\"}],\"@index\":\"admin\"}", Index, "admin" },
        { "@index on a set in @graph", "{\"@context\":{\"name\":\"https://schema.org/name\"},\"@graph\":[{\"@set\":[{\"@id\":\"urn:a\",\"name\":\"A\"}],\"@index\":\"admin\"}]}", Index, "admin" },
        { "@index on a set under @included", Vc(Subject("\"name\":\"n\",\"@included\":{\"@set\":[{\"id\":\"urn:a\",\"name\":\"A\"}],\"@index\":\"admin\"}")), Index, "admin" },
        { "@index on a set inside a list", Vc(Subject("\"steps\":[{\"@set\":[\"a\"],\"@index\":\"admin\"}]"), V2With("{\"steps\":{\"@id\":\"https://e.example/vocab#steps\",\"@container\":\"@list\"}}")), Index, "admin" },
        { "@index on a set object, @set aliased by @id", Vc(Subject("\"name\":{\"set\":[\"Alice\"],\"@index\":\"admin\"}"), V2With("{\"set\":{\"@id\":\"@set\"}}")), Index, "admin" },
        // The processor resolves aliases through chains and in scope (PR #37 re-review 5688560817).
        { "@index on a set object, both keywords aliased through a chain", Vc(Subject("\"name\":{\"s2\":[\"Alice\"],\"i2\":\"admin\"}"), V2With("{\"s\":\"@set\",\"s2\":\"s\",\"i\":\"@index\",\"i2\":\"i\"}")), Index, "admin" },
        { "@index on a set object, @set aliased through a chain", Vc(Subject("\"name\":{\"s2\":[\"Alice\"],\"@index\":\"admin\"}"), V2With("{\"s\":\"@set\",\"s2\":\"s\"}")), Index, "admin" },
        { "@index on a set object, @index aliased through a chain", Vc(Subject("\"name\":{\"@set\":[\"Alice\"],\"i2\":\"admin\"}"), V2With("{\"i\":\"@index\",\"i2\":\"i\"}")), Index, "admin" },
        { "@index on a set object, @set aliased by @id through a chain", Vc(Subject("\"name\":{\"s2\":[\"Alice\"],\"@index\":\"admin\"}"), V2With("{\"s\":\"@set\",\"s2\":{\"@id\":\"s\"}}")), Index, "admin" },
        { "@index on a set object, aliases from a property-scoped context", Vc(Subject("\"label\":{\"s\":[\"Alice\"],\"i\":\"admin\"}"), V2With("{\"label\":{\"@id\":\"https://schema.org/name\",\"@context\":{\"s\":\"@set\",\"i\":\"@index\"}}}")), Index, "admin" },
        // Expansion drops a null value with its @index, so the index would go unsigned too.
        { "@index on a null value", Vc(Subject("\"name\":\"n\",\"description\":{\"@value\":null,\"@index\":\"admin\"}")), Index, "admin" },
        { "@index map key", Vc(Subject("\"notes\":{\"first\":\"a\"}"), V2With("{\"notes\":{\"@id\":\"https://e.example/vocab#notes\",\"@container\":\"@index\"}}")), Index, "first" },
        { "respelled: %2E%2E segment", Vc("\"credentialSubject\":{\"id\":\"https://e.example/x/%2E%2E/users/alice\",\"name\":\"n\"}"), RespelledIri, "%2E" },
        { "respelled: .. segment", Vc("\"credentialSubject\":{\"id\":\"https://e.example/x/../users/alice\",\"name\":\"n\"}"), RespelledIri, "/x/" },
        { "respelled: . segment", Vc("\"credentialSubject\":{\"id\":\"https://e.example/./users/alice\",\"name\":\"n\"}"), RespelledIri, "/./" },
        { "respelled: unreserved escape", Vc("\"credentialSubject\":{\"id\":\"https://e.example/users/%61lice\",\"name\":\"n\"}"), RespelledIri, "%61" },
        { "respelled: non-ASCII escape", Vc("\"credentialSubject\":{\"id\":\"https://e.example/users/caf%C3%A9\",\"name\":\"n\"}"), RespelledIri, "%C3" },
        { "respelled: trailing soft hyphen", Vc("\"credentialSubject\":{\"id\":\"https://e.example/7/%C2%AD\",\"name\":\"n\"}"), RespelledIri, "%C2" },
        { "respelled: upper-case scheme and host", Vc("\"credentialSubject\":{\"id\":\"HTTPS://E.EXAMPLE/users/alice\",\"name\":\"n\"}"), RespelledIri, "E.EXAMPLE" },
        { "respelled: default port", Vc("\"credentialSubject\":{\"id\":\"https://e.example:443/users/alice\",\"name\":\"n\"}"), RespelledIri, ":443" },
        { "respelled: fragment escape", Vc("\"credentialSubject\":{\"id\":\"https://e.example/users#%61lice\",\"name\":\"n\"}"), RespelledIri, "%61" },
        { "respelled: query escape", Vc("\"credentialSubject\":{\"id\":\"https://e.example/users?q=%7e\",\"name\":\"n\"}"), RespelledIri, "%7e" },
        // dotNetRDF resolves against @base with System.Uri, so "users/%61lice" would sign as
        // <https://e.example/users/alice>, the same as "users/alice" (adversarial review, B1).
        { "@base respelling a relative IRI", "{\"@context\":{\"@base\":\"https://e.example/\",\"name\":\"https://schema.org/name\"},\"@id\":\"users/%61lice\",\"name\":\"n\"}", Base, "%61lice" },
        { "@base in a scoped context", Vc(Subject("\"knows\":{\"id\":\"users/%61lice\"}"), V2With("{\"knows\":{\"@id\":\"https://schema.org/knows\",\"@context\":{\"@base\":\"https://e.example/\"}}}")), Base, "%61lice" },
        // dotNetRDF's node equality compares parsed URI components, so the store would hold one
        // subject (or datatype) for two distinct RDF IRIs and drop the second's statements (PR #37 review).
        { "subjects differing only by an empty path", Vc("\"credentialSubject\":[{\"id\":\"https://e.example\",\"name\":\"A\"},{\"id\":\"https://e.example/\",\"name\":\"A\"}]"), MergedTerms, "e.example" },
        // The store also looks graphs up by that equality: the second graph's statements would be printed
        // under the first graph's name (adversarial review, F2).
        { "graph names differing only by an empty path", Vc(Subject("\"name\":\"n\",\"@included\":[{\"@id\":\"https://g.example\",\"@graph\":[{\"@id\":\"urn:a\",\"name\":\"1\"}]},{\"@id\":\"https://g.example/\",\"@graph\":[{\"@id\":\"urn:b\",\"name\":\"2\"}]}]")), MergedTerms, "g.example" },
        // dotNetRDF's language-tag pattern ends in $, which also matches before a final newline (F3).
        { "language tag with a trailing newline", Vc(Subject("\"name\":{\"@value\":\"x\",\"@language\":\"en\\n\"}")), MalformedLanguageTag, "en\n" },
        { "default language with a trailing newline", Vc(Subject("\"name\":\"x\""), V2With("{\"@language\":\"en\\n\"}")), MalformedLanguageTag, "en\n" },
        // Newtonsoft reads both as an infinity, so they would sign as one "Infinity" (F5).
        { "numbers beyond the double range", Vc(Subject("\"rank\":[1e400,2e400]"), WithUndefinedTerms), NonFiniteNumber, "1e400" },
        { "number beyond the double range in @json", Vc(Subject("\"data\":{\"a\":1e400}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), NonFiniteNumber, "1e400" },
        { "datatypes differing only by an empty path", Vc(Subject("\"name\":[{\"@value\":\"x\",\"@type\":\"https://e.example\"},{\"@value\":\"x\",\"@type\":\"https://e.example/\"}]")), MergedTerms, "e.example" },
        { "respelled datatype IRI", Vc(Subject("\"name\":{\"@value\":\"x\",\"@type\":\"https://e.example/x/../datatype\"}")), RespelledIri, "datatype" },
    };

    [Theory]
    [MemberData(nameof(LossyDocuments))]
    public void CanonicalizeJsonLd_LossyInput_ThrowsDataLossNamingTheCause(string @case, string document, string phrase, string content)
    {
        var act = () => Canonicalizer.CanonicalizeJsonLd(Parse(document));

        var ex = act.Should().Throw<JsonLdDataLossException>(@case).Which;
        ex.Message.Should().Be($"The JSON-LD input cannot be canonicalized without losing data: it {phrase}.");
        ex.Message.Should().NotContain(content);
        ex.InnerException.Should().BeNull("dotNetRDF's own messages quote the input");
    }

    public static TheoryData<string, string, string> CarriedDocuments() => new()
    {
        // case, document, an N-Quads fragment the output must contain verbatim
        { "plain credential", Vc(Subject("\"name\":\"Alice\"")), "<did:example:alice> <https://schema.org/name> \"Alice\" ." },
        { "host-only URL", Vc(Subject("\"name\":\"n\"")).Replace("did:example:issuer", "https://issuer.example"), "<https://issuer.example> ." },
        { "IDN host", Vc("\"credentialSubject\":{\"id\":\"https://café.example/x\",\"name\":\"n\"}"), "<https://café.example/x>" },
        { "percent-encoded space and slash", Vc("\"credentialSubject\":{\"id\":\"https://e.example/a%20b/c%2Fd\",\"name\":\"n\"}"), "<https://e.example/a%20b/c%2Fd>" },
        { "query string", Vc("\"credentialSubject\":{\"id\":\"https://e.example/a?x=1&y=2\",\"name\":\"n\"}"), "<https://e.example/a?x=1&y=2>" },
        { "zcap root id", Vc("\"credentialSubject\":{\"id\":\"urn:zcap:root:https%3A%2F%2Fapi.example%2Fitems\",\"name\":\"n\"}"), "<urn:zcap:root:https%3A%2F%2Fapi.example%2Fitems>" },
        { "DID URL with a fragment", Vc("\"credentialSubject\":{\"id\":\"did:example:123#key-1\",\"name\":\"n\"}"), "<did:example:123#key-1>" },
        { "did:web with an encoded port", Vc("\"credentialSubject\":{\"id\":\"did:web:example.com%3A8443\",\"name\":\"n\"}"), "<did:web:example.com%3A8443>" },
        { "undefined terms under undefined-terms/v2", Vc(Subject("\"clearanceLevel\":\"admin\""), WithUndefinedTerms), "<https://www.w3.org/ns/credentials/undefined-term#clearanceLevel> \"admin\"" },
        { "BMP non-ASCII term under undefined-terms/v2", Vc(Subject("\"café\":\"x\""), WithUndefinedTerms), "<https://www.w3.org/ns/credentials/undefined-term#café>" },
        { "language-tagged string", Vc(Subject("\"name\":{\"@value\":\"x\",\"@language\":\"en-US\"}")), "\"x\"@en-us" },
        { "@json literal", Vc(Subject("\"data\":{\"a\":[1,2]}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "\"{\\\"a\\\":[1,2]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON>" },
        { "null value", Vc(Subject("\"name\":\"n\",\"description\":null")), "<did:example:alice> <https://schema.org/name> \"n\" ." },
        { "blank-node subject", Vc("\"credentialSubject\":{\"name\":\"n\"}"), "_:c14n0 <https://schema.org/name> \"n\" ." },
        { "set object without @index", Vc(Subject("\"name\":{\"@set\":[\"Alice\"]}")), "<did:example:alice> <https://schema.org/name> \"Alice\" ." },
        { "@json term whose payload holds @set and @index", Vc(Subject("\"data\":{\"@set\":[1],\"@index\":\"x\"}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "<https://e.example/vocab#data> \"{\\\"@index\\\":\\\"x\\\",\\\"@set\\\":[1]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "@json value object whose payload holds @set and @index", Vc(Subject("\"data\":{\"@value\":{\"@set\":[1],\"@index\":\"x\"},\"@type\":\"@json\"}"), V2With("{\"data\":\"https://e.example/vocab#data\"}")), "<https://e.example/vocab#data> \"{\\\"@index\\\":\\\"x\\\",\\\"@set\\\":[1]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        // The set-object check rewrites only objects holding a set key and an index key, so these stay as
        // written: JSON literals holding keyword-shaped keys, and sets under @reverse (PR #37 review 5687415441).
        { "@json term whose payload holds @set and @list", Vc(Subject("\"data\":{\"@set\":[1],\"@list\":[2]}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "\"{\\\"@list\\\":[2],\\\"@set\\\":[1]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "@json term whose payload holds @list then @set", Vc(Subject("\"data\":{\"@list\":[2],\"@set\":[1]}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "\"{\\\"@list\\\":[2],\\\"@set\\\":[1]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "@json value object whose payload holds @set and @list", Vc(Subject("\"data\":{\"@type\":\"@json\",\"@value\":{\"@set\":[1],\"@list\":[2]}}"), V2With("{\"data\":\"https://e.example/vocab#data\"}")), "\"{\\\"@list\\\":[2],\\\"@set\\\":[1]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "@json payload holding @set, @index and @graph", Vc(Subject("\"data\":{\"@set\":[1],\"@index\":\"x\",\"@graph\":[2]}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "\"{\\\"@graph\\\":[2],\\\"@index\\\":\\\"x\\\",\\\"@set\\\":[1]}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "set under @reverse", Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"@set\":[{\"id\":\"did:example:bob\"}]}}}"), "<did:example:bob> <https://schema.org/knows> <did:example:alice> ." },
        { "aliased set under @reverse", Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"set\":[{\"id\":\"did:example:bob\"}]}}}", V2With("{\"set\":\"@set\"}")), "<did:example:bob> <https://schema.org/knows> <did:example:alice> ." },
        // A scoped context that is never activated defines nothing where the terms are used, so the
        // JSON-coerced "s" stays a literal (PR #37 re-review 5688560817).
        { "aliases in a scoped context that is never activated", "{\"@context\":[\"" + V2 + "\",{\"s\":{\"@id\":\"urn:s\",\"@type\":\"@json\"},\"i\":\"urn:i\",\"unused\":{\"@id\":\"urn:unused\",\"@context\":{\"s\":\"@set\",\"i\":\"@index\"}}}],\"id\":\"urn:doc\",\"s\":{\"@value\":{\"foo\":\"bar\"}},\"i\":\"x\"}", "<urn:doc> <urn:i> \"x\" .\n<urn:doc> <urn:s> \"{\\\"@value\\\":{\\\"foo\\\":\\\"bar\\\"}}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "@index alias that nothing uses", Vc(Subject("\"name\":{\"@set\":[\"Alice\"]}"), V2With("{\"i\":\"@index\",\"i2\":\"i\"}")), "<did:example:alice> <https://schema.org/name> \"Alice\" ." },
        { "properties that share names with aliases defined only in a literal",Vc(Subject("\"data\":{\"@context\":{\"s\":\"@set\",\"idx\":\"@index\"}},\"knows\":{\"id\":\"urn:n\",\"s\":\"1\",\"idx\":\"x\"}"), V2With("{\"s\":\"https://e.example/vocab#s\",\"idx\":\"https://e.example/vocab#idx\",\"knows\":\"https://schema.org/knows\",\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "<urn:n> <https://e.example/vocab#idx> \"x\" ." },
        { "@base: null", Vc(Subject("\"name\":\"n\""), V2With("{\"@base\":null}")), "<did:example:alice> <https://schema.org/name> \"n\" ." },
        { "@base that resolves nothing", Vc(Subject("\"name\":\"n\""), V2With("{\"@base\":\"https://e.example/\"}")), "<did:example:alice> <https://schema.org/name> \"n\" ." },
        { "@json term whose payload holds a @base key", Vc(Subject("\"data\":{\"@base\":\"ordinary application data\"}"), V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")), "<https://e.example/vocab#data> \"{\\\"@base\\\":\\\"ordinary application data\\\"}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "@json value object whose payload holds a @base key", Vc(Subject("\"data\":{\"@value\":{\"@base\":\"x\"},\"@type\":\"@json\"}"), V2With("{\"data\":\"https://e.example/vocab#data\"}")), "<https://e.example/vocab#data> \"{\\\"@base\\\":\\\"x\\\"}\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> ." },
        { "IRIs differing by an empty query or fragment", Vc("\"credentialSubject\":[{\"id\":\"https://e.example/a?\",\"name\":\"A\"},{\"id\":\"https://e.example/a#\",\"name\":\"A\"}]"), "<https://e.example/a#> <https://schema.org/name> \"A\" .\n<https://e.example/a?> <https://schema.org/name> \"A\" ." },
        // Literal values are not Unicode-normalized: a decomposed é is signed as written.
        { "decomposed (NFD) literal", Vc(Subject("\"name\":\"" + Decomposed + "\"")), "<https://schema.org/name> \"" + Decomposed + "\" ." },
    };

    [Theory]
    [MemberData(nameof(CarriedDocuments))]
    public void CanonicalizeJsonLd_LosslessInput_KeepsEveryIriAsWritten(string @case, string document, string expected)
    {
        Canonical(document).Should().Contain(expected, @case);
    }

    [Fact]
    public void CanonicalizeNQuads_RespelledIri_Throws()
    {
        const string respelled = "<https://e.example/x/../b> <https://e.example/p> \"o\" .\n";
        const string exact = "<https://e.example/b> <https://e.example/p> \"o\" .\n";

        var canonicalize = () => Canonicalizer.CanonicalizeNQuads(respelled);
        var map = () => Canonicalizer.CanonicalizeNQuadsToMap(respelled);

        canonicalize.Should().Throw<RdfCanonicalizationException>()
            .WithMessage($"The N-Quads input cannot be canonicalized as written: it {RespelledIri}.");
        map.Should().Throw<RdfCanonicalizationException>();
        Canonicalizer.CanonicalizeNQuads(exact).Should().Be(exact);
    }

    [Fact]
    public void CanonicalizeJsonLd_JsonWhoseMeaningIsUnpredictable_Throws()
    {
        // The suites check this before calling, but the canonicalizer is public API (adversarial
        // review, F4): an unpaired surrogate read as U+FFFD, or a duplicate member of which the last wins.
        var surrogate = "{\"@context\":\"" + V2 + "\",\"@id\":\"urn:s\",\"name\":\"a" + HostileJson.LoneEscape("DC00") + "b\"}";
        var duplicate = "{\"@context\":\"" + V2 + "\",\"@id\":\"urn:s\",\"name\":\"Alice\",\"name\":\"Mallory\"}";
        var duplicateContext = "{\"@context\":\"" + V2 + "\",\"@context\":{\"name\":\"https://evil.example/name\"},\"@id\":\"urn:s\",\"name\":\"x\"}";

        foreach (var (json, problem) in new[]
        {
            (surrogate, HostileJson.Surrogate), (duplicate, HostileJson.Duplicate), (duplicateContext, HostileJson.Duplicate),
        })
        {
            var act = () => Canonicalizer.CanonicalizeJsonLd(HostileJson.Parse(json));
            act.Should().Throw<RdfCanonicalizationException>().WithMessage($"The JSON-LD input {problem}.");
        }
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task VerifyProof_DuplicateMemberCalledDirectly_IsTransformationError(string cryptosuite)
    {
        // Through the pipeline this was already a document-level PROOF_TRANSFORMATION_ERROR (issue #33);
        // calling the suite directly reached the canonicalizer, which let the last duplicate win.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var proof = await suite.CreateProofAsync(Parse(Signed), Options(cryptosuite), signer);
        var duplicated = HostileJson.Parse(HostileJson.LastMember(Signed, "\"issuer\":\"did:example:mallory\""));

        var result = suite.VerifyProof(duplicated, proof, publicKey);

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofTransformationError);
    }

    [Fact]
    public void CanonicalizeNQuads_UnpairedSurrogateEscape_Throws()
    {
        // UTF-8 output would carry it as U+FFFD, the same bytes as a real U+FFFD (F4).
        var lone = "<urn:s> <urn:p> \"a" + HostileJson.Esc(0xDC00) + "b\" .\n";

        var act = () => Canonicalizer.CanonicalizeNQuads(lone);

        act.Should().Throw<RdfCanonicalizationException>()
            .WithMessage($"The N-Quads input cannot be canonicalized as written: it {UnpairedSurrogate}.");
        Canonicalizer.CanonicalizeNQuads("<urn:s> <urn:p> \"a" + HostileJson.Esc(0xFFFD) + "b\" .\n").Should().NotBeEmpty();
    }

    [Fact]
    public void CanonicalizeJsonLd_ScopedBaseInARemoteContext_Throws()
    {
        // dotNetRDF ignores a remote context's own @base but honors one in a scoped context it defines,
        // so "users/%61lice" signed as "users/alice" (adversarial review, F1).
        var loader = new MapLoader(new Dictionary<string, string>
        {
            [MapLoader.Url] = "{\"@context\":{\"label\":\"https://schema.org/name\","
                + "\"friend\":{\"@id\":\"https://schema.org/knows\",\"@context\":{\"@base\":\"https://e.example/\"}},"
                + "\"Person\":{\"@id\":\"https://schema.org/Person\",\"@context\":{\"@base\":\"https://e.example/\"}}}}",
        });
        var canonicalizer = new RdfcDocumentCanonicalizer(loader);
        var propertyScoped = Parse("{\"@context\":\"" + MapLoader.Url + "\",\"@id\":\"urn:s\",\"friend\":{\"@id\":\"users/%61lice\",\"label\":\"A\"}}");
        var typeScoped = Parse("{\"@context\":\"" + MapLoader.Url + "\",\"@id\":\"users/%61lice\",\"@type\":\"Person\",\"label\":\"A\"}");

        foreach (var document in new[] { propertyScoped, typeScoped })
        {
            var act = () => canonicalizer.CanonicalizeJsonLd(document);
            act.Should().Throw<JsonLdDataLossException>()
                .WithMessage($"The JSON-LD input cannot be canonicalized without losing data: it {Base}.");
        }
    }

    [Fact]
    public void CanonicalizeJsonLd_SetAliasesFromARemoteContext_StillCatchADroppedIndex()
    {
        var loader = new MapLoader(new Dictionary<string, string>
        {
            [MapLoader.Url] = "{\"@context\":{\"set\":\"@set\",\"idx\":\"@index\",\"label\":\"https://schema.org/name\"}}",
        });
        var canonicalizer = new RdfcDocumentCanonicalizer(loader);
        var indexed = Parse("{\"@context\":\"" + MapLoader.Url + "\",\"@id\":\"urn:s\",\"label\":{\"set\":[\"A\"],\"idx\":\"admin\"}}");
        var plain = Parse("{\"@context\":\"" + MapLoader.Url + "\",\"@id\":\"urn:s\",\"label\":{\"set\":[\"A\"]}}");
        // An inline alias of the remote one (PR #37 re-review 5688560817).
        var chained = Parse("{\"@context\":[\"" + MapLoader.Url + "\",{\"idx2\":\"idx\"}],\"@id\":\"urn:s\",\"label\":{\"set\":[\"A\"],\"idx2\":\"admin\"}}");

        foreach (var document in new[] { indexed, chained })
        {
            var act = () => canonicalizer.CanonicalizeJsonLd(document);
            act.Should().Throw<JsonLdDataLossException>()
                .WithMessage($"The JSON-LD input cannot be canonicalized without losing data: it {Index}.");
        }

        Encoding.UTF8.GetString(canonicalizer.CanonicalizeJsonLd(plain)).Should().Be("<urn:s> <https://schema.org/name> \"A\" .\n");
    }

    [Fact]
    public void CanonicalizeJsonLd_RemoteContextsOwnBase_ResolvesNothing()
    {
        // JSON-LD 1.1 ignores a remote context's own @base, so nothing is resolved and nothing refused.
        var loader = new MapLoader(new Dictionary<string, string>
        {
            [MapLoader.Url] = "{\"@context\":{\"@base\":\"https://e.example/\",\"label\":\"https://schema.org/name\"}}",
        });
        var document = Parse("{\"@context\":\"" + MapLoader.Url + "\",\"@id\":\"https://e.example/users/alice\",\"label\":\"A\"}");

        var nquads = Encoding.UTF8.GetString(new RdfcDocumentCanonicalizer(loader).CanonicalizeJsonLd(document));

        nquads.Should().Be("<https://e.example/users/alice> <https://schema.org/name> \"A\" .\n");
    }

    [Fact]
    public void CanonicalizeNQuads_DistinctTermsTheStoreWouldMerge_Throws()
    {
        const string merged = "<https://e.example> <urn:p> <urn:o> .\n<https://e.example/> <urn:p> <urn:o> .\n";
        const string duplicate = "<https://e.example> <urn:p> <urn:o> .\n<https://e.example> <urn:p> <urn:o> .\n";
        const string twoStatements = "<https://e.example> <urn:p> <urn:o> .\n<https://e.example/> <urn:q> <urn:o> .\n";

        var canonicalize = () => Canonicalizer.CanonicalizeNQuads(merged);

        canonicalize.Should().Throw<RdfCanonicalizationException>()
            .WithMessage($"The N-Quads input cannot be canonicalized as written: it {MergedTerms}.");

        // Graph names: the statements stay distinct, but the second would be printed in the first's graph (F2).
        foreach (var graphs in new[]
        {
            "<urn:a> <urn:p> \"1\" <https://g.example> .\n<urn:b> <urn:p> \"2\" <https://g.example/> .\n",
            "<urn:b> <urn:p> \"2\" <https://g.example/> .\n<urn:a> <urn:p> \"1\" <https://g.example> .\n",
        })
        {
            var graphMerge = () => Canonicalizer.CanonicalizeNQuads(graphs);
            graphMerge.Should().Throw<RdfCanonicalizationException>().WithMessage($"*it {MergedTerms}.");
        }

        Canonicalizer.CanonicalizeNQuads(duplicate).Should().Be("<https://e.example> <urn:p> <urn:o> .\n", "an exact duplicate is the same RDF statement");
        Canonicalizer.CanonicalizeNQuads(twoStatements).Should().Be(
            "<https://e.example/> <urn:q> <urn:o> .\n<https://e.example> <urn:p> <urn:o> .\n", "each statement keeps its own spelling");
    }

    [Fact]
    public void CanonicalizeJsonLd_LoaderThatChangesItsAnswer_IsReadOncePerCanonicalization()
    {
        // The audit and the parse expand separately. If each loaded the context itself, the second
        // answer here (a term mapped to an IRI dotNetRDF drops without a warning) would reach only
        // the parse, and the property would vanish from the signed bytes unnoticed.
        var loader = new ChangingLoader(
            "{\"@context\":{\"clearance\":\"https://e.example/vocab#clearance\"}}",
            "{\"@context\":{\"clearance\":\"https://e.example/vocab#clearance#dropped\"}}");
        var canonicalizer = new RdfcDocumentCanonicalizer(loader);
        var document = Parse("{\"@context\":\"" + ChangingLoader.Url + "\",\"@id\":\"did:example:alice\",\"clearance\":\"admin\"}");

        var nquads = Encoding.UTF8.GetString(canonicalizer.CanonicalizeJsonLd(document));

        nquads.Should().Be("<did:example:alice> <https://e.example/vocab#clearance> \"admin\" .\n");
        loader.Loads.Should().Be(1);
    }

    [Fact]
    public void CanonicalizeJsonLd_Import_FailsClosed()
    {
        // @import merges a remote context into a local one, so it could carry a @base along, which the
        // input check cannot see. dotNetRDF fails on @import while the base is null; if an upgrade
        // makes it work, this fails and the remote @base needs the input check's treatment.
        var canonicalizer = new RdfcDocumentCanonicalizer(new ChangingLoader(
            "{\"@context\":{\"@base\":\"https://e.example/\"}}", "{\"@context\":{\"@base\":\"https://e.example/\"}}"));
        var document = Parse("{\"@context\":{\"@version\":1.1,\"@import\":\"" + ChangingLoader.Url + "\",\"name\":\"https://schema.org/name\"},"
            + "\"@id\":\"users/%61lice\",\"name\":\"n\"}");

        var act = () => canonicalizer.CanonicalizeJsonLd(document);

        act.Should().Throw<RdfCanonicalizationException>();
    }

    private sealed class MapLoader(Dictionary<string, string> contexts) : IDocumentLoader
    {
        public const string Url = "https://ctx.example/friends";

        public LoadedContextDocument Load(Uri url) => contexts.TryGetValue(url.AbsoluteUri, out var content)
            ? new LoadedContextDocument(url, content)
            : OfflineDocumentLoader.Instance.Load(url);
    }

    private sealed class ChangingLoader(string first, string later) : IDocumentLoader
    {
        public const string Url = "https://e.example/contexts/changing";

        public int Loads { get; private set; }

        public LoadedContextDocument Load(Uri url)
        {
            if (url.AbsoluteUri != Url)
            {
                return OfflineDocumentLoader.Instance.Load(url);
            }

            Loads++;
            return new LoadedContextDocument(url, Loads == 1 ? first : later);
        }
    }

    // ------------------------------------------------------------------ the RDFC suites

    public static TheoryData<string> Suites() => new() { EddsaRdfc2022Cryptosuite.CryptosuiteName, EcdsaRdfc2019Cryptosuite.CryptosuiteName };

    private static (ICryptosuite Suite, ISigner Signer, PublicKeyMaterial PublicKey) SuiteAndKey(string cryptosuite)
    {
        var keyType = cryptosuite == EddsaRdfc2022Cryptosuite.CryptosuiteName ? KeyType.Ed25519 : KeyType.P256;
        var keyPair = Fx.KeyGen.FromPrivateKey(keyType, Enumerable.Repeat((byte)0x36, 32).ToArray());
        ICryptosuite suite = keyType == KeyType.Ed25519 ? new EddsaRdfc2022Cryptosuite() : new EcdsaRdfc2019Cryptosuite();
        return (suite, Fx.Signer(keyPair), PublicKeyMaterial.FromRaw(keyType, keyPair.PublicKey));
    }

    private static DataIntegrityProof Options(string cryptosuite) => new()
    {
        Cryptosuite = cryptosuite,
        Created = "2026-10-28T00:00:00Z",
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    private static readonly string Signed = Vc(Subject("\"name\":\"Alice\"")).Replace("did:example:issuer", "https://issuer.example/i")
        .Replace("did:example:alice", "https://e.example/users/alice");

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task CreateProof_LossyDocument_ThrowsProofGenerationException(string cryptosuite)
    {
        var (suite, signer, _) = SuiteAndKey(cryptosuite);

        var act = () => suite.CreateProofAsync(Parse(Vc(Subject("\"clearanceLevel\":\"admin\""))), Options(cryptosuite), signer);

        (await act.Should().ThrowAsync<ProofGenerationException>())
            .WithMessage("*cannot be RDFC-canonicalized without losing data*")
            .WithInnerException<JsonLdDataLossException>();
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task CreateProof_ProofOptionTheContextDoesNotDefine_ThrowsProofGenerationException(string cryptosuite)
    {
        var (suite, signer, _) = SuiteAndKey(cryptosuite);
        var options = Options(cryptosuite) with
        {
            AdditionalProperties = new Dictionary<string, JsonElement> { ["capabilityChain"] = Parse("[\"urn:zcap:root:x\"]") },
        };

        var act = () => suite.CreateProofAsync(Parse(Signed), options, signer);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithInnerException<JsonLdDataLossException>();
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task CreateProof_CredentialsV1Alone_RefusesTheProofConfiguration(string cryptosuite)
    {
        // credentials/v1 defines the credential but not DataIntegrityProof, so the configuration's
        // cryptosuite, purpose and method would go unsigned; data-integrity/v2 defines them.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        const string credential = ",\"id\":\"urn:uuid:1\",\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:example:issuer\","
            + "\"issuanceDate\":\"2026-01-01T00:00:00Z\",\"credentialSubject\":{\"id\":\"did:example:alice\"}}";
        var v1Only = Parse("{\"@context\":[\"" + V1 + "\"]" + credential);
        var withDataIntegrity = Parse("{\"@context\":[\"" + V1 + "\",\"https://w3id.org/security/data-integrity/v2\"]" + credential);

        var act = () => suite.CreateProofAsync(v1Only, Options(cryptosuite), signer);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithInnerException<JsonLdDataLossException>();
        var proof = await suite.CreateProofAsync(withDataIntegrity, Options(cryptosuite), signer);
        suite.VerifyProof(withDataIntegrity, proof, publicKey).Verified.Should().BeTrue();
    }

    public static TheoryData<string, string> Tampers()
    {
        // Each of these verified against a proof over Signed before issue #36.
        var data = new TheoryData<string, string>();
        foreach (var cryptosuite in new[] { EddsaRdfc2022Cryptosuite.CryptosuiteName, EcdsaRdfc2019Cryptosuite.CryptosuiteName })
        {
            foreach (var tamper in new[]
            {
                "add an undefined claim", "inject a second subject", "inject a refreshService", "append a type",
                "inject a nested node", "respell the subject id", "respell the issuer",
            })
            {
                data.Add(cryptosuite, tamper);
            }
        }

        return data;
    }

    private static JsonElement Tamper(JsonElement document, string tamper) => Fx.Mutate(document, vc =>
    {
        switch (tamper)
        {
            case "add an undefined claim":
                vc["credentialSubject"]!["clearanceLevel"] = "admin";
                break;
            case "inject a second subject":
                vc["credentialSubject"] = new JsonArray(
                    vc["credentialSubject"]!.DeepClone(),
                    new JsonObject { ["id"] = "did:example:mallory[0]", ["name"] = "Mallory" });
                break;
            case "inject a refreshService":
                vc["refreshService"] = new JsonObject { ["id"] = "https://evil.example/r?u[0]=1", ["type"] = "RefreshService" };
                break;
            case "append a type":
                vc["type"] = new JsonArray("VerifiableCredential", "Admin[0]Credential");
                break;
            case "inject a nested node":
                vc["credentialSubject"]!["knows"] = new JsonObject { ["id"] = "https://org.example/g?x[0]", ["name"] = "admins" };
                break;
            case "respell the subject id":
                vc["credentialSubject"]!["id"] = "https://e.example/x/%2E%2E/users/alice";
                break;
            case "respell the issuer":
                vc["issuer"] = "HTTPS://ISSUER.EXAMPLE/i";
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(tamper), tamper, null);
        }
    });

    [Theory]
    [MemberData(nameof(Tampers))]
    public async Task VerifyProof_TamperThatCanonicalizationWouldDrop_IsDataLossDetectionError(string cryptosuite, string tamper)
    {
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var proof = await suite.CreateProofAsync(Parse(Signed), Options(cryptosuite), signer);

        suite.VerifyProof(Parse(Signed), proof, publicKey).Verified.Should().BeTrue();

        var result = suite.VerifyProof(Tamper(Parse(Signed), tamper), proof, publicKey);
        result.Verified.Should().BeFalse(tamper);
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task VerifyProof_SubjectTheStoreWouldMergeWithASignedOne_IsDataLossDetectionError(string cryptosuite)
    {
        // PR #37 review, P1: before the fix, appending the trailing-slash subject still verified.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var document = Parse(Vc("\"credentialSubject\":[{\"id\":\"https://e.example\",\"name\":\"Alice\"}]"));
        var proof = await suite.CreateProofAsync(document, Options(cryptosuite), signer);

        JsonElement Append(string id) => Fx.Mutate(document, vc =>
            ((JsonArray)vc["credentialSubject"]!).Add(new JsonObject { ["id"] = id, ["name"] = "Alice" }));

        var merged = suite.VerifyProof(Append("https://e.example/"), proof, publicKey);
        merged.Verified.Should().BeFalse();
        merged.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);

        var added = suite.VerifyProof(Append("https://e.example/other"), proof, publicKey);
        added.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError, "an ordinary extra statement breaks the signature");

        suite.VerifyProof(Append("https://e.example"), proof, publicKey).Verified
            .Should().BeTrue("an exact duplicate adds no RDF statement");
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task VerifyProof_StatementMovedIntoAGraphTheStoreWouldMerge_IsDataLossDetectionError(string cryptosuite)
    {
        // Adversarial review, F2: moving urn:b into graph https://g.example/ still verified.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        string WithGraphs(string graphs) => Vc(Subject("\"name\":\"n\",\"@included\":[" + graphs + "]"));
        const string a = "{\"@id\":\"urn:a\",\"name\":\"1\"}";
        const string b = "{\"@id\":\"urn:b\",\"name\":\"2\"}";
        var signed = Parse(WithGraphs("{\"@id\":\"https://g.example\",\"@graph\":[" + a + "," + b + "]}"));
        var proof = await suite.CreateProofAsync(signed, Options(cryptosuite), signer);

        var moved = suite.VerifyProof(
            Parse(WithGraphs("{\"@id\":\"https://g.example\",\"@graph\":[" + a + "]},{\"@id\":\"https://g.example/\",\"@graph\":[" + b + "]}")),
            proof, publicKey);
        moved.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);

        var elsewhere = suite.VerifyProof(
            Parse(WithGraphs("{\"@id\":\"https://g.example\",\"@graph\":[" + a + "]},{\"@id\":\"https://h.example/\",\"@graph\":[" + b + "]}")),
            proof, publicKey);
        elsewhere.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError, "a real move is a signature failure");
    }

    public static TheoryData<string, string, string, string> IndexedSetShapes()
    {
        // contexts, set key, index key: the keywords, and aliases the processor resolves through a
        // chain (PR #37 re-reviews 5686538504 and 5688560817)
        var shapes = new (string Contexts, string Set, string Index)[]
        {
            ("\"" + V2 + "\"", "@set", "@index"),
            (V2With("{\"s\":\"@set\",\"s2\":\"s\",\"i\":\"@index\",\"i2\":\"i\"}"), "s2", "i2"),
            (V2With("{\"s\":\"@set\",\"s2\":\"s\"}"), "s2", "@index"),
            (V2With("{\"i\":\"@index\",\"i2\":\"i\"}"), "@set", "i2"),
            (V2With("{\"s\":\"@set\",\"s2\":{\"@id\":\"s\"}}"), "s2", "@index"),
        };

        var data = new TheoryData<string, string, string, string>();
        foreach (var cryptosuite in new[] { EddsaRdfc2022Cryptosuite.CryptosuiteName, EcdsaRdfc2019Cryptosuite.CryptosuiteName })
        {
            foreach (var (contexts, set, index) in shapes)
            {
                data.Add(cryptosuite, contexts, set, index);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(IndexedSetShapes))]
    public async Task SetObjectIndex_IsRefusedAtCreateAndVerify(string cryptosuite, string contexts, string setKey, string indexKey)
    {
        // Replacing a signed name with {"@set":[name],"@index":...} verified, whatever the index said,
        // because expansion dropped it.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var document = Parse(Vc(Subject("\"name\":\"Alice\""), contexts));
        var proof = await suite.CreateProofAsync(document, Options(cryptosuite), signer);
        JsonElement Name(string value, string? index = null) => Fx.Mutate(document, vc => vc["credentialSubject"]!["name"] = JsonNode.Parse(
            "{\"" + setKey + "\":[\"" + value + "\"]" + (index is null ? "" : ",\"" + indexKey + "\":\"" + index + "\"") + "}"));

        var create = () => suite.CreateProofAsync(Name("Alice", "admin"), Options(cryptosuite), signer);
        (await create.Should().ThrowAsync<ProofGenerationException>()).WithInnerException<JsonLdDataLossException>();

        foreach (var index in new[] { "admin", "guest" })
        {
            suite.VerifyProof(Name("Alice", index), proof, publicKey).Problems
                .Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
        }

        suite.VerifyProof(Name("Mallory"), proof, publicKey).Problems
            .Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError, "a changed value breaks the signature");
        suite.VerifyProof(Name("Alice"), proof, publicKey).Verified
            .Should().BeTrue("a set without @index carries nothing more than its values");
    }

    public static TheoryData<string, string, string> SetAndLiteralShapes()
    {
        // Lossless documents the set-object check must leave alone, signed and verified by both suites,
        // each with a change that must still break the signature (PR #37 review 5687415441).
        var literal = V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}");
        // Aliases only a scoped context defines, and it is never activated (PR #37 re-review 5688560817).
        var inactive = V2With("{\"s\":{\"@id\":\"urn:s\",\"@type\":\"@json\"},\"i\":\"urn:i\",\"unused\":{\"@id\":\"urn:unused\",\"@context\":{\"s\":\"@set\",\"i\":\"@index\"}}}");
        var shapes = new (string Document, string Tampered)[]
        {
            (Vc("\"s\":{\"@value\":{\"foo\":\"bar\"}},\"i\":\"x\"", inactive), Vc("\"s\":{\"@value\":{\"foo\":\"baz\"}},\"i\":\"x\"", inactive)),
            (Vc(Subject("\"data\":{\"@set\":[1],\"@list\":[2]}"), literal), Vc(Subject("\"data\":{\"@set\":[1],\"@list\":[3]}"), literal)),
            (Vc(Subject("\"data\":{\"@type\":\"@json\",\"@value\":{\"@list\":[2],\"@set\":[1]}}"), V2With("{\"data\":\"https://e.example/vocab#data\"}")),
             Vc(Subject("\"data\":{\"@type\":\"@json\",\"@value\":{\"@list\":[2],\"@set\":[3]}}"), V2With("{\"data\":\"https://e.example/vocab#data\"}"))),
            (Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"@set\":[{\"id\":\"did:example:bob\"}]}}}"),
             Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"@set\":[{\"id\":\"did:example:mallory\"}]}}}")),
            (Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"set\":[{\"id\":\"did:example:bob\"}]}}}", V2With("{\"set\":\"@set\"}")),
             Vc("\"credentialSubject\":{\"id\":\"did:example:alice\",\"@reverse\":{\"https://schema.org/knows\":{\"set\":[{\"id\":\"did:example:mallory\"}]}}}", V2With("{\"set\":\"@set\"}"))),
        };

        var data = new TheoryData<string, string, string>();
        foreach (var cryptosuite in new[] { EddsaRdfc2022Cryptosuite.CryptosuiteName, EcdsaRdfc2019Cryptosuite.CryptosuiteName })
        {
            foreach (var (document, tampered) in shapes)
            {
                data.Add(cryptosuite, document, tampered);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(SetAndLiteralShapes))]
    public async Task LosslessSetAndLiteralShapes_SignAndVerify(string cryptosuite, string document, string tampered)
    {
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var proof = await suite.CreateProofAsync(Parse(document), Options(cryptosuite), signer);

        suite.VerifyProof(Parse(document), proof, publicKey).Verified.Should().BeTrue();
        suite.VerifyProof(Parse(tampered), proof, publicKey).Problems
            .Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task JsonLiteralHoldingABaseKey_IsSignedVerbatim(string cryptosuite)
    {
        // PR #37 review, P2: a "@base" key inside a JSON literal is data, not a context.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var document = Parse(Vc(
            Subject("\"data\":{\"@base\":\"ordinary application data\"}"),
            V2With("{\"data\":{\"@id\":\"https://e.example/vocab#data\",\"@type\":\"@json\"}}")));
        var proof = await suite.CreateProofAsync(document, Options(cryptosuite), signer);

        suite.VerifyProof(document, proof, publicKey).Verified.Should().BeTrue();

        var tampered = Fx.Mutate(document, vc => vc["credentialSubject"]!["data"]!["@base"] = "other application data");
        suite.VerifyProof(tampered, proof, publicKey).Problems
            .Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError, "the literal is signed");
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task Pipeline_Verify_PassesTheDataLossCodeThrough(string cryptosuite)
    {
        var (_, signer, publicKey) = SuiteAndKey(cryptosuite);
        var pipeline = new DataIntegrityProofPipeline(RdfcCryptosuiteRegistration.CreateWithRdfcSuites());
        var secured = await pipeline.AddProofAsync(Parse(Signed), Options(cryptosuite), signer);

        var result = pipeline.Verify(Tamper(secured, "add an undefined claim"), publicKey);

        result.Verified.Should().BeFalse();
        result.ProofResults.Should().ContainSingle().Which.Problems
            .Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task UndefinedTermsContext_SignsTheClaim_SoTamperingItBreaksTheSignature(string cryptosuite)
    {
        // VCDM 2.0 §5.2: the sanctioned way to sign terms no context defines.
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var document = Parse(Vc(Subject("\"clearanceLevel\":\"viewer\""), WithUndefinedTerms));
        var proof = await suite.CreateProofAsync(document, Options(cryptosuite), signer);

        suite.VerifyProof(document, proof, publicKey).Verified.Should().BeTrue();

        var result = suite.VerifyProof(Fx.Mutate(document, vc => vc["credentialSubject"]!["clearanceLevel"] = "admin"), proof, publicKey);
        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task ChangingASignedValue_IsStillASignatureFailure(string cryptosuite)
    {
        var (suite, signer, publicKey) = SuiteAndKey(cryptosuite);
        var proof = await suite.CreateProofAsync(Parse(Signed), Options(cryptosuite), signer);

        var result = suite.VerifyProof(Fx.Mutate(Parse(Signed), vc => vc["credentialSubject"]!["name"] = "Mallory"), proof, publicKey);

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
    }

    // ------------------------------------------------------------------ bbs-2023

    private static (byte[] Sk, byte[] HmacKey) BbsKeyMaterial()
    {
        var keyMat = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        return (
            Convert.FromHexString(keyMat.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMat.GetProperty("hmacKeyString").GetString()!));
    }

    private static DataIntegrityProof BbsOptions() => new()
    {
        Type = DataIntegrityProof.DataIntegrityProofType,
        Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
        Created = "2023-08-15T23:36:38Z",
        VerificationMethod = "did:key:zUC7Derd#zUC7Derd",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    private static JsonElement WindDoc() => Fx.Json("w3c", "vc-di-bbs", "TestVectors", "windDoc.json");

    private static string[] WindMandatory()
        => JsonSerializer.Deserialize<string[]>(Fx.Text("w3c", "vc-di-bbs", "TestVectors", "windMandatory.json"))!;

    [BbsFact]
    public async Task Bbs2023_CreateBaseProof_LossyDocument_ThrowsProofGenerationException()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var lossy = Fx.Mutate(WindDoc(), vc => vc["credentialSubject"]!["id"] = "urn:uuid:sailor[0]");

        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(lossy, BbsOptions(), sk, hmacKey, WindMandatory());

        (await act.Should().ThrowAsync<ProofGenerationException>())
            .WithMessage("*cannot be RDFC-canonicalized without losing data*")
            .WithInnerException<JsonLdDataLossException>();
    }

    // bbs-2023 relabeled blank nodes and deskolemized by rewriting text across whole N-Quad lines, so a
    // literal holding "<urn:bnid:_:b0>" was signed as "_:b0": a holder could swap one for the other
    // and still verify, and a literal holding "_:c14n0" did not verify at all (adversarial review).
    [BbsTheory]
    [InlineData("<urn:bnid:_:b0>", "_:b0")]
    [InlineData("_:b0", "_:b1")]
    [InlineData("_:c14n0", "_:c14n1")]
    public async Task Bbs2023_LiteralHoldingLabelText_IsSignedAsWritten(string note, string swapped)
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc => vc["credentialSubject"]!["note"] = note);
        var baseProof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/note"], Convert.FromHexString("113377aa"));
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
        var unsecured = Fx.Mutate(reveal, vc => vc.Remove("proof"));

        suite.VerifyProof(unsecured, derivedProof, pk).Verified.Should().BeTrue();
        suite.VerifyProof(Fx.Mutate(unsecured, vc => vc["credentialSubject"]!["note"] = swapped), derivedProof, pk)
            .Verified.Should().BeFalse("the literal is signed as written");
    }

    // Skolem ids are urn:bnid: IRIs read back as blank nodes, so an issuer's own IRI there would be too.
    [BbsTheory]
    [InlineData("\"id\":\"urn:bnid:_:b0\"")]
    [InlineData("\"id\":\"bn:_:b0\"")]
    public async Task Bbs2023_CreateBaseProof_DocumentUsingTheSkolemNamespace_ThrowsProofGenerationException(string member)
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(new JsonObject { ["bn"] = "urn:bnid:" });
            vc["credentialSubject"]!["owner"] = JsonNode.Parse("{" + member + "}");
        });

        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());

        (await act.Should().ThrowAsync<ProofGenerationException>())
            .WithInnerException<JsonLdDataLossException>().WithMessage("*urn:bnid: namespace*");
    }

    [BbsTheory]
    [InlineData("""{"extra":{"@id":"urn:extra","@type":"@json"}}""", """{"a":1,"nested":[null,{"name":"x"}]}""", "", """{"a":2,"nested":[null,{"name":"x"}]}""", """{"a":1,"nested":[null,{"name":"x"}]}""")]
    [InlineData("""{"extra":"urn:extra","v":"@value"}""", """{"@value":{"a":1},"@type":"@json"}""", "", """{"@value":{"a":2},"@type":"@json"}""", """{"@value":{"a":1},"@type":"@json"}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@id"}}""", """{"urn:k1":{"name":"x","note":"withhold"},"urn:k2":{"name":"ignore"}}""", "/urn:k1/name", """{"urn:k1":{"name":"y"}}""", """{"urn:k1":{"name":"x"}}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@language"}}""", """{"en":"x","fr":"y","id":"halo"}""", "/en", """{"en":"z"}""", """{"en":"x"}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@type"}}""", """{"urn:testType":{"name":"x","note":"withhold"}}""", "/urn:testType/name", """{"urn:testType":{"name":"y"}}""", """{"urn:testType":{"name":"x"}}""")]
    [InlineData("""{"extra":"urn:extra","v":"@value"}""", """{"v":"x"}""", "", """{"v":"y"}""", """{"v":"x"}""")]
    [InlineData("""{"extra":"urn:extra","v":"@value"}""", """{"v":{"a":1},"@type":"@json"}""", "", """{"v":{"a":2},"@type":"@json"}""", """{"v":{"a":1},"@type":"@json"}""")]
    [InlineData("""{"extra":"urn:extra"}""", """[{"name":"x","note":"withhold"}]""", "/0/name", """[{"name":"y"}]""", """[{"name":"x"}]""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@type"},"a":"@id"}""", """{"urn:testType":{"name":"x","note":"withhold"}}""", "/urn:testType/name", """{"urn:testType":{"name":"y"}}""", """{"urn:testType":{"name":"x"}}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@type":"@json"},"a":"@id"}""", """{"@id":"literal","a":1}""", "", """{"@id":"literal","a":2}""", """{"@id":"literal","a":1}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@id"}}""", """{"@none":{"name":"x","note":"withhold"}}""", "/@none/name", """{"@none":{"name":"y"}}""", """{"@none":{"name":"x"}}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@id"}}""", """{"@none":[{"name":"x"},{"name":"w","note":"withhold"}]}""", "/@none/1/name", """{"@none":[{"name":"y"}]}""", """{"@none":[{"name":"w"}]}""")]
    [InlineData("""{"extra":"urn:extra","e":"urn:extra"}""", """{"name":"x","note":"withhold"}""", "/name", """{"name":"y"}""", """{"name":"x"}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@context":{"v":"@value","q":"@language"}}}""", """{"v":"Example label","q":"en"}""", "", """{"v":"Changed label","q":"en"}""", """{"v":"Example label","q":"en"}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@context":{"v":"@value","q":"@direction"}}}""", """{"v":"Example label","q":"rtl"}""", "", """{"v":"Changed label","q":"rtl"}""", """{"v":"Example label","q":"rtl"}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@context":{"v":"@value","q":"@type"}}}""", """{"v":"Example label","q":"urn:example:datatype"}""", "", """{"v":"Changed label","q":"urn:example:datatype"}""", """{"v":"Example label","q":"urn:example:datatype"}""")]
    [InlineData("""{"extra":{"@id":"urn:extra","@container":"@language"}}""", """{"en":"Welcome","id":"Selamat datang"}""", "", """{"en":"Hello","id":"Selamat datang"}""", """{"en":"Welcome","id":"Selamat datang"}""")]
    public async Task Bbs2023_DisclosesExpandedShapesUsingSourcePointers(
        string context, string value, string suffix, string changed, string disclosed)
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse(context));
            vc["credentialSubject"]!["extra"] = JsonNode.Parse(value);
        });
        var pointer = "/credentialSubject/extra" + suffix;
        var key = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        foreach (var mandatory in new[] { false, true })
        {
            var mandatoryPointers = mandatory ? WindMandatory().Append(pointer).ToArray() : WindMandatory();
            var baseProof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, mandatoryPointers);
            var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
            var reveal = suite.DeriveProof(secured, mandatory ? [] : [pointer], Convert.FromHexString("113377aa"));
            var actual = reveal.GetProperty("credentialSubject").GetProperty("extra");
            JsonElement.DeepEquals(actual, Parse(disclosed)).Should().BeTrue(actual.GetRawText());
            pipeline.Verify(reveal, key).Verified.Should().BeTrue();

            var tampered = Fx.Mutate(reveal, vc => vc["credentialSubject"]!["extra"] = JsonNode.Parse(changed));
            pipeline.Verify(tampered, key).Verified.Should().BeFalse();
        }
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Bbs2023_RejectsPointersInsideAnOpaqueJsonLiteral(bool explicitValue)
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse(explicitValue ? """
                {"extra":"urn:extra","v":"@value","same":{"@id":"urn:extra","@type":"@json"}}
                """ : """
                {"extra":{"@id":"urn:extra","@type":"@json"},"same":{"@id":"urn:extra","@type":"@json"}}
                """));
            vc["credentialSubject"]!["extra"] = JsonNode.Parse(explicitValue
                ? """{"v":{"a":1,"b":2},"@type":"@json"}""" : """{"a":1,"b":2}""");
            vc["credentialSubject"]!["same"] = JsonNode.Parse("""{"a":1}""");
        });
        var partialPointer = explicitValue ? "/credentialSubject/extra/v/a" : "/credentialSubject/extra/a";
        var act = () => suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, [partialPointer]);
        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*not a whole statement*");

        var proof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        FluentActions.Invoking(() => suite.DeriveProof(secured, [partialPointer], default))
            .Should().Throw<ProofGenerationException>().WithMessage("*not a whole statement*");
    }

    [Theory]
    [InlineData("@language", "en", "root")]
    [InlineData("@language", "en", "property")]
    [InlineData("@language", "en", "type")]
    [InlineData("@type", "urn:example:datatype", "property")]
    [InlineData("@direction", "rtl", "property")]
    public void ExpandedSkolemization_UsesTheActiveContextToFindWholeValues(
        string keyword, string metadata, string scope)
    {
        var aliases = new JsonObject
        {
            ["v"] = "@value",
            ["qualifier"] = keyword,
            ["indexAlias"] = "@index",
        };
        var context = new JsonObject
        {
            ["claim"] = "urn:example:claim",
            ["ordinary"] = "urn:example:ordinary",
            ["labels"] = new JsonObject { ["@id"] = "urn:example:labels", ["@container"] = "@language" },
            ["qualified"] = new JsonObject { ["@id"] = "urn:example:qualified", ["@type"] = "urn:example:datatype" },
        };
        var document = new JsonObject
        {
            ["@context"] = context,
            ["@id"] = "urn:example:entity",
            ["claim"] = new JsonObject { ["v"] = "Example", ["qualifier"] = metadata },
            ["ordinary"] = "Plain text",
            ["labels"] = new JsonObject { ["en"] = "Example name", ["fr"] = "Nom" },
            ["qualified"] = "Application label",
        };
        if (scope == "property")
        {
            context["claim"] = new JsonObject { ["@id"] = "urn:example:claim", ["@context"] = aliases };
        }
        else if (scope == "type")
        {
            context["ExampleType"] = new JsonObject { ["@id"] = "urn:example:class", ["@context"] = aliases };
            document["@type"] = "ExampleType";
        }
        else
        {
            foreach (var alias in aliases)
            {
                context[alias.Key] = alias.Value!.DeepClone();
            }
        }

        var canonicalizer = new RdfcDocumentCanonicalizer();
        var layout = canonicalizer.SkolemizeJsonLd(Parse(document.ToJsonString()), canonicalizer.CreateContextCache());

        layout.WholeValues.Should().ContainSingle().Which.Should().BeSameAs(layout.Document["claim"]);
        JsonPointer.SelectsPartOfAValue(layout.Document, "/claim/v", layout.WholeValues).Should().BeTrue();
        JsonPointer.SelectsPartOfAValue(layout.Document, "/claim/qualifier", layout.WholeValues).Should().BeTrue();
        foreach (var pointer in new[] { "/claim", "/ordinary", "/labels/en", "/qualified" })
        {
            JsonPointer.SelectsPartOfAValue(layout.Document, pointer, layout.WholeValues).Should().BeFalse(pointer);
        }
        JsonNode.DeepEquals(layout.Document["@context"], context).Should().BeTrue();
        layout.Document["claim"]!.AsObject().ContainsKey("@index").Should().BeFalse();
    }

    [Fact]
    public void ExpandedSkolemization_UsesOriginalNestedLayoutForValueMetadata()
    {
        var document = Parse("""
            {
              "@context": {
                "claim": "urn:example:claim",
                "v": "@value",
                "metadata": "@nest",
                "locale": "@language"
              },
              "@id": "urn:example:entity",
              "claim": {"v": "Example name", "metadata": {"locale": "en"}}
            }
            """);
        var canonicalizer = new RdfcDocumentCanonicalizer();

        var layout = canonicalizer.SkolemizeJsonLd(document, canonicalizer.CreateContextCache());

        layout.WholeValues.Should().ContainSingle().Which.Should().BeSameAs(layout.Document["claim"]);
        JsonPointer.SelectsPartOfAValue(layout.Document, "/claim/metadata/locale", layout.WholeValues).Should().BeTrue();
        JsonPointer.SelectsPartOfAValue(layout.Document, "/claim", layout.WholeValues).Should().BeFalse();
    }

    [Fact]
    public void ExpandedSkolemization_LeavesOrdinaryTypedValuesInNestedPropertiesSelectable()
    {
        var document = Parse("""
            {
              "@context": {
                "first": "@nest",
                "second": "@nest",
                "firstLabel": {"@id": "urn:example:first", "@type": "urn:example:datatype"},
                "secondLabel": {"@id": "urn:example:second", "@type": "urn:example:datatype"}
              },
              "@id": "urn:example:entity",
              "first": {"@type": "urn:example:class-one", "firstLabel": "First normal label"},
              "second": {"@type": "urn:example:class-two", "secondLabel": "Second normal label"}
            }
            """);
        var canonicalizer = new RdfcDocumentCanonicalizer();

        var layout = canonicalizer.SkolemizeJsonLd(document, canonicalizer.CreateContextCache());

        layout.WholeValues.Should().BeEmpty();
        JsonPointer.SelectsPartOfAValue(layout.Document, "/first/firstLabel", layout.WholeValues).Should().BeFalse();
        JsonPointer.SelectsPartOfAValue(layout.Document, "/second/secondLabel", layout.WholeValues).Should().BeFalse();
    }

    [Fact]
    public void ExpandedSkolemization_ReportsAnExplicitScopedIndexAsDataLoss()
    {
        var document = Parse("""
            {
              "@context": {
                "claim": {
                  "@id": "urn:example:claim",
                  "@context": {"v": "@value", "locale": "@language", "order": "@index"}
                }
              },
              "@id": "urn:example:entity",
              "claim": {"v": "Example name", "locale": "en", "order": "position"}
            }
            """);
        var canonicalizer = new RdfcDocumentCanonicalizer();

        FluentActions.Invoking(() => canonicalizer.SkolemizeJsonLd(document, canonicalizer.CreateContextCache()))
            .Should().Throw<JsonLdDataLossException>().WithMessage("*uses @index*");
    }

    [BbsFact]
    public async Task Bbs2023_RejectsSelectingOnlyAnAliasedLanguageValue()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse("""{"extra":"urn:extra","v":"@value"}"""));
            vc["credentialSubject"]!["extra"] = JsonNode.Parse("""{"v":"x","@language":"en"}""");
        });

        var act = () => suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, ["/credentialSubject/extra/v"]);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*not a whole statement*");
    }

    [BbsFact]
    public async Task Bbs2023_WrappedCanonicalizerRetainsTheCheckedCompactPath()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite(new DuringCanonicalizer(() => { }));
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse("""{"extra":{"@id":"urn:extra","@type":"@json"}}"""));
            vc["credentialSubject"]!["extra"] = JsonNode.Parse("""{"value":"Example"}""");
        });

        var act = () => suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());

        (await act.Should().ThrowAsync<ProofGenerationException>())
            .WithInnerException<JsonLdDataLossException>().WithMessage("*skolemization would change it*");
    }

    [Fact]
    public void ExpandedSkolemization_RefusesAnUnresolvedIdentityAndTypeSpelling()
    {
        var document = Parse("""
            {
              "@context": {
                "first": {"@id":"urn:example:first","@context":{"entry":"@id","caption":"urn:example:caption"}},
                "second": {"@id":"urn:example:second","@context":{"entry":"@type","caption":"urn:example:caption"}}
              },
              "@id": "urn:example:entity",
              "first": {"entry":"urn:example:child","caption":"First entry"},
              "second": {"entry":"urn:example:category","caption":"Second entry"}
            }
            """);
        var canonicalizer = new RdfcDocumentCanonicalizer();

        FluentActions.Invoking(() => canonicalizer.SkolemizeJsonLd(document, canonicalizer.CreateContextCache()))
            .Should().Throw<RdfCanonicalizationException>().WithMessage("*unresolved identity or type metadata*");
    }

    [BbsTheory]
    [InlineData("urn:example:service")]
    [InlineData("_:service")]
    public async Task Bbs2023_CarriesAnAliasedIdentityAndKeepsTheTypeScope(string identifier)
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse("""
                {
                    "profile": "urn:example:profile",
                    "entity": "@id",
                    "kind": "@type",
                    "Profile": {
                        "@id": "urn:example:profile-class",
                        "@context": {"nickname": "urn:example:nickname", "size": "urn:example:size"}
                    }
                }
                """));
            vc["credentialSubject"]!["profile"] = new JsonObject
            {
                ["entity"] = identifier,
                ["kind"] = new JsonArray("Profile", "urn:example:verified"),
                ["nickname"] = "Example profile",
                ["size"] = 2,
            };
        });
        var proof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));

        var reveal = suite.DeriveProof(secured, ["/credentialSubject/profile/nickname"], default);

        var profile = reveal.GetProperty("credentialSubject").GetProperty("profile");
        if (identifier.StartsWith("_:", StringComparison.Ordinal))
        {
            // Selection copies only a non-blank node identifier onto a node on the path (VC Data Integrity 1.1 §4.7.14).
            profile.TryGetProperty("entity", out _).Should().BeFalse();
        }
        else
        {
            profile.GetProperty("entity").GetString().Should().Be(identifier);
        }

        profile.GetProperty("kind").EnumerateArray().Select(type => type.GetString()).Should().Equal("Profile", "urn:example:verified");
        profile.GetProperty("nickname").GetString().Should().Be("Example profile");
        profile.TryGetProperty("size", out _).Should().BeFalse();
        Verify(reveal, suite, sk).Should().BeTrue();
    }

    [BbsFact]
    public async Task Bbs2023_SelectsAnOrdinaryScopedIdOnlyWhenRequested()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse("""
                {
                    "catalogRecord": {
                        "@id": "urn:example:catalog-record",
                        "@context": {
                            "id": {"@id": "urn:example:reference", "@type": "@id"},
                            "title": "urn:example:title"
                        }
                    }
                }
                """));
            vc["credentialSubject"]!["catalogRecord"] = JsonNode.Parse("""
                {"id":"urn:example:catalog-entry","title":"Example record"}
                """);
        });
        var proof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));

        var title = suite.DeriveProof(secured, ["/credentialSubject/catalogRecord/title"], default);
        var reference = suite.DeriveProof(secured, ["/credentialSubject/catalogRecord/id"], default);

        JsonElement.DeepEquals(title.GetProperty("credentialSubject").GetProperty("catalogRecord"),
            Parse("""{"title":"Example record"}""")).Should().BeTrue();
        JsonElement.DeepEquals(reference.GetProperty("credentialSubject").GetProperty("catalogRecord"),
            Parse("""{"id":"urn:example:catalog-entry"}""")).Should().BeTrue();
        Verify(title, suite, sk).Should().BeTrue();
        Verify(reference, suite, sk).Should().BeTrue();
    }

    [BbsFact]
    public async Task Bbs2023_SelectsAnOrdinaryScopedTypeOnlyWhenRequested()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse("""
                {
                    "catalogRecord": {
                        "@id": "urn:example:catalog-record",
                        "@context": {
                            "type": {"@id": "urn:example:category", "@type": "@id"},
                            "title": "urn:example:title"
                        }
                    }
                }
                """));
            vc["credentialSubject"]!["catalogRecord"] = JsonNode.Parse("""
                {"type":"urn:example:books","title":"Example record"}
                """);
        });
        var proof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));

        var title = suite.DeriveProof(secured, ["/credentialSubject/catalogRecord/title"], default);
        var category = suite.DeriveProof(secured, ["/credentialSubject/catalogRecord/type"], default);

        JsonElement.DeepEquals(title.GetProperty("credentialSubject").GetProperty("catalogRecord"),
            Parse("""{"title":"Example record"}""")).Should().BeTrue();
        JsonElement.DeepEquals(category.GetProperty("credentialSubject").GetProperty("catalogRecord"),
            Parse("""{"type":"urn:example:books"}""")).Should().BeTrue();
        Verify(title, suite, sk).Should().BeTrue();
        Verify(category, suite, sk).Should().BeTrue();
    }

    [Theory]
    [InlineData("warning", "*reported warnings*")]
    [InlineData("missing", "*lost*provenance*")]
    [InlineData("unannotated", "*invalid*provenance*")]
    [InlineData("unexpected", "*invalid*provenance*")]
    [InlineData("duplicate", "*invalid*provenance*")]
    public void ExpandedSkolemization_RejectsIncompleteKeywordProbeProvenance(string condition, string message)
    {
        const string property = "urn:example:scratch-owner";
        var owner = new ExpandedSkolemization.KeywordProbeOwner(new JsonObject());
        var annotatedValue = new JValue("owner");
        annotatedValue.AddAnnotation(condition == "unexpected"
            ? new ExpandedSkolemization.KeywordProbeOwner(owner.Source) : owner);
        var value = condition == "unannotated" ? new JValue("owner") : annotatedValue;
        var tag = new JObject { ["@value"] = value };
        var expanded = condition == "missing" ? new JArray() : new JArray(new JObject
        {
            [property] = condition == "duplicate" ? new JArray(tag, tag.DeepClone()) : new JArray(tag),
        });

        FluentActions.Invoking(() => ExpandedSkolemization.MatchKeywordProbeOwners(
                expanded, property, [owner], hasWarnings: condition == "warning"))
            .Should().Throw<RdfCanonicalizationException>().WithMessage(message);
    }

    [BbsFact]
    public async Task Bbs2023_PreservesAnAliasedIdentifierAndTypesInTwoNestEntries()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(JsonNode.Parse("""
                {
                    "profile": "urn:example:profile",
                    "entity": "@id",
                    "kind": "@type",
                    "details": "@nest",
                    "caption": "urn:example:caption"
                }
                """));
            vc["credentialSubject"]!["profile"] = JsonNode.Parse("""
                {
                    "entity": "urn:example:catalog-entry",
                    "details": [
                        {"kind": "urn:example:profile", "caption": "Public record"},
                        {"kind": "urn:example:directory", "caption": "Directory record"}
                    ]
                }
                """);
        });

        var canonicalizer = new RdfcDocumentCanonicalizer();
        var layout = canonicalizer.SkolemizeJsonLd(document, canonicalizer.CreateContextCache());
        JsonNode.DeepEquals(layout.Document["credentialSubject"]!["profile"],
            JsonNode.Parse(document.GetProperty("credentialSubject").GetProperty("profile").GetRawText())).Should().BeTrue();
        Encoding.UTF8.GetString(canonicalizer.CanonicalizeJsonLd(Parse(layout.Document.ToJsonString())))
            .Should().NotContain("https://example.invalid/bbs-keyword/");
        var proof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));

        var reveal = suite.DeriveProof(secured, ["/credentialSubject/profile/details/0/caption"], default);

        JsonElement.DeepEquals(reveal.GetProperty("credentialSubject").GetProperty("profile"), Parse("""
            {
                "entity": "urn:example:catalog-entry",
                "details": [{"kind": "urn:example:profile", "caption": "Public record"}]
            }
            """)).Should().BeTrue();
        Verify(reveal, suite, sk).Should().BeTrue();
    }

    private static bool Verify(JsonElement reveal, Bbs2023Cryptosuite suite, byte[] privateKey)
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        var key = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2,
            Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, privateKey).PublicKey);
        return new DataIntegrityProofPipeline(registry).Verify(reveal, key).Verified;
    }

    [BbsFact]
    public async Task Bbs2023_UsesOneContextSnapshotPerIssuanceAndDerivation()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        const string first = """{"@context":{"extra":{"@id":"urn:extra","@type":"@json"}}}""";
        const string later = """{"@context":{"extra":{"@id":"urn:different","@type":"@json"}}}""";
        var issuerLoader = new ChangingLoader(first, later);
        var holderLoader = new ChangingLoader(first, later);
        var issuer = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(issuerLoader));
        var holder = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(holderLoader));
        var document = Fx.Mutate(WindDoc(), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(ChangingLoader.Url);
            vc["credentialSubject"]!["extra"] = JsonNode.Parse("""{"a":1}""");
        });
        var proof = await issuer.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        var reveal = holder.DeriveProof(secured, ["/credentialSubject/extra"], default);

        issuerLoader.Loads.Should().Be(1);
        holderLoader.Loads.Should().Be(1);

        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new MapLoader(
            new Dictionary<string, string> { [ChangingLoader.Url] = first })));
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(verifier);
        var key = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
        new DataIntegrityProofPipeline(registry).Verify(reveal, key).Verified.Should().BeTrue();
    }

    // PR #37 review (5685854125): the issuer signs a @json value that already carries an @id, which
    // skolemization leaves alone. Verification used to skolemize the reveal blindly, so a holder who
    // deleted that member had it re-inserted, recreating the signed bytes: the deletion still verified.
    // Verification no longer skolemizes (PR #42): the reveal is canonicalized as given, so the deleted
    // member changes the signed JSON literal and the BBS proof fails.
    [BbsFact]
    public async Task Bbs2023_VerifyProof_RevealWithADeletedMemberOfAJsonValue_FailsVerification()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var document = Parse("{\"@context\":[\"" + V2 + "\",{\"data\":{\"@id\":\"urn:data\",\"@type\":\"@json\"}}],"
            + "\"@id\":\"urn:doc\",\"type\":\"VerifiableCredential\",\"data\":{\"@id\":\"urn:bnid:_:b0\",\"a\":1}}");
        var baseProof = await suite.CreateBaseProofAsync(document, BbsOptions(), sk, hmacKey, []);
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, ["/data"], Convert.FromHexString("113377aa"));
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        var deleted = Fx.Mutate(reveal, vc => ((JsonObject)vc["data"]!).Remove("@id"));
        var changed = Fx.Mutate(reveal, vc => vc["data"]!["a"] = 2);
        ProofVerificationResult Direct(JsonElement securedReveal)
            => suite.VerifyProof(Fx.Mutate(securedReveal, vc => vc.Remove("proof")), derivedProof, pk);

        Direct(reveal).Verified.Should().BeTrue();
        pipeline.Verify(reveal, pk).Verified.Should().BeTrue();

        Direct(deleted).Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        var throughPipeline = pipeline.Verify(deleted, pk);
        throughPipeline.Verified.Should().BeFalse();
        throughPipeline.ProofResults.Should().ContainSingle().Which.Problems
            .Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);

        Direct(changed).Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError, "a changed value breaks the signature");
        pipeline.Verify(changed, pk).Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs2023_VerifyProof_RevealWithInjectedDroppedNode_IsDataLossDetectionError()
    {
        var (sk, hmacKey) = BbsKeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var baseProof = await suite.CreateBaseProofAsync(WindDoc(), BbsOptions(), sk, hmacKey, WindMandatory());
        var secured = Fx.Mutate(WindDoc(), vc => vc["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
        var unsecured = Fx.Mutate(reveal, vc => vc.Remove("proof"));

        suite.VerifyProof(unsecured, derivedProof, pk).Verified.Should().BeTrue();

        var tampered = Fx.Mutate(unsecured, vc => vc["credentialSubject"]!["sponsor"] = new JsonObject { ["id"] = "urn:uuid:sponsor[0]", ["name"] = "x" });
        var result = suite.VerifyProof(tampered, derivedProof, pk);

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
    }
}
