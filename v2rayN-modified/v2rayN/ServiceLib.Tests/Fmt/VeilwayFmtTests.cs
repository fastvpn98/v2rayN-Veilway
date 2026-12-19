using ServiceLib.Enums;
using ServiceLib.Handler.Fmt;

namespace ServiceLib.Tests.Fmt;

public class VeilwayFmtTests
{
    [Test]
    public async Task Resolve_WgWsWithDialIp_PopulatesEditableNativeProfileAndGeneratesJson()
    {
        var uri = "vwg://kAX1dGqURNwFekvtE%2BQGylVncstyLYjM7SaonQC93nU%3D@spent-participant-routine-jim.trycloudflare.com:443?transport=wg-ws&path=%2Fwg&pbk=6mies2TrHu6k7%2B2bVhgWP8kkLwyl2ZJcefS0dnEJJx0%3D&addr=10.77.0.2%2F32&mtu=1280&dial_ip=162.159.135.42&dns=1.1.1.1,8.8.8.8#Iran-Veilway-Bridge";

        var profile = VeilwayFmt.Resolve(uri, out var msg);

        await profile.Should().NotBeNull();
        await msg.Should().BeEmpty();
        await profile!.ConfigType.Should().BeEqualTo(EConfigType.Veilway);
        await profile.CoreType.Should().BeEqualTo(ECoreType.veilway);
        await profile.Address.Should().BeEqualTo("162.159.135.42");
        await profile.Port.Should().BeEqualTo(443);
        await profile.Sni.Should().BeEqualTo("spent-participant-routine-jim.trycloudflare.com");
        await profile.Password.Should().BeEqualTo("kAX1dGqURNwFekvtE+QGylVncstyLYjM7SaonQC93nU=");
        await profile.Remarks.Should().BeEqualTo("Iran-Veilway-Bridge");

        var extra = profile.GetProtocolExtra();
        await extra.VeilwayTransport.Should().BeEqualTo("wg-ws");
        await extra.VeilwayHost.Should().BeEqualTo("spent-participant-routine-jim.trycloudflare.com");
        await extra.VeilwayPath.Should().BeEqualTo("/wg");
        await extra.WgPublicKey.Should().BeEqualTo("6mies2TrHu6k7+2bVhgWP8kkLwyl2ZJcefS0dnEJJx0=");

        // User edits Clean IP directly in UI
        profile.Address = "104.18.2.50";
        var gen = VeilwayFmt.GenerateCoreConfig(profile);
        await gen.Success.Should().BeTrue();
        var json = gen.Data?.ToString() ?? string.Empty;
        await json.Contains("\"transport\": \"wg-ws\"").Should().BeTrue();
        await json.Contains("\"server\": \"104.18.2.50\"").Should().BeTrue();
        await json.Contains("\"host\": \"spent-participant-routine-jim.trycloudflare.com\"").Should().BeTrue();
        await json.Contains("\"sni\": \"spent-participant-routine-jim.trycloudflare.com\"").Should().BeTrue();
        await json.Contains("\"listen\": \"127.0.0.1:10818\"").Should().BeTrue();
    }

    [Test]
    public async Task Resolve_NativeTransportsAndRoundTrip_PreservesAllFields()
    {
        var uri = "vwg://MIH/IdctcfEn0EdCRyYHXy/n1fNku9XwhO5qEA/FnX0=@162.159.135.42:443?transport=fronted-shaped&host=cdn.example.com&sni=cdn.example.com&path=/api/upload&pbk=qrUS6e9KxPn9bk6QtLYKWS/+3UOfpZtURrD+MoCeogk=&tpk=hqXBtGWxlhIp8YA9gDxRXmmc1MclPBmShD+D22lRC00=&secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&shape=post-stream&http2=full&addr=10.66.0.2/32&mtu=1280&pins=abc123&self_signed=1#NativeFronted";

        var profile = FmtHandler.ResolveConfig(uri, out var msg);
        await profile.Should().NotBeNull();
        await msg.Should().BeEmpty();
        await profile!.ConfigType.Should().BeEqualTo(EConfigType.Veilway);

        var exported = FmtHandler.GetShareUri(profile);
        await exported.Should().NotBeNull();
        await exported!.StartsWith("vwg://").Should().BeTrue();

        var reparsed = VeilwayFmt.Resolve(exported!, out var msg2);
        await reparsed.Should().NotBeNull();
        await msg2.Should().BeEmpty();
        var ex = reparsed!.GetProtocolExtra();
        await ex.VeilwayTransport.Should().BeEqualTo("fronted-shaped");
        await ex.VeilwayShape.Should().BeEqualTo("post-stream");
        await ex.VeilwayHttp2.Should().BeEqualTo("full");
        await ex.VeilwayTransportPublicKey.Should().BeEqualTo("hqXBtGWxlhIp8YA9gDxRXmmc1MclPBmShD+D22lRC00=");
        await ex.VeilwayTransportSecret.Should().BeEqualTo("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        await ex.VeilwaySelfSigned.Should().BeTrue();

        var gen = VeilwayFmt.GenerateCoreConfig(reparsed);
        await gen.Success.Should().BeTrue();
        var json = gen.Data?.ToString() ?? string.Empty;
        await json.Contains("\"transport\": \"fronted-shaped\"").Should().BeTrue();
        await json.Contains("\"shape\": \"post-stream\"").Should().BeTrue();
        await json.Contains("\"http2\": \"full\"").Should().BeTrue();
        await json.Contains("\"self_signed\": true").Should().BeTrue();
    }

    [Test]
    public async Task IsVeilwaySubLink_DetectsOfficialAndHttpsSubLinksOnly()
    {
        await VeilwayFmt.IsVeilwaySubLink("veilway://sub/example.trycloudflare.com/sub/main#v1.abc.def.ghi").Should().BeTrue();
        await VeilwayFmt.IsVeilwaySubLink("https://example.com/sub/main#v1.abc.def.ghi").Should().BeTrue();
        await VeilwayFmt.IsVeilwaySubLink("https://example.com/normal-sub").Should().BeFalse();
        await VeilwayFmt.IsVeilwaySubLink("vwg://priv@1.2.3.4:443?pbk=pub").Should().BeFalse();
    }

    [Test]
    public async Task Resolve_NativeWsFromResolveSub_GeneratesValidCoreJson()
    {
        var uri = "vwg://VYDjsedyoSunETs4UFfxFZMln9wBZmgf85mzNJQHo2U%3D@104.16.230.132:443?transport=ws&pbk=LRQp97L5wB2iJaFhzbHvYFkwI7dTBbQrbw14v5GTugQ%3D&secret=mVlqbYYp0C2Cyt0EkQIqGOVjbamGj7oXIdEUVPiW%2Fso%3D&addr=10.66.0.5%2F32&mtu=1280&tpk=hqXBtGWxlhIp8YA9gDxRXmmc1MclPBmShD%2BD22lRC00%3D&host=testing-years-whole-materials.trycloudflare.com&sni=testing-years-whole-materials.trycloudflare.com&path=%2Fveilway-ws-tunnel&dns=10.66.0.1#Veilway-main-ws-1";

        var profile = VeilwayFmt.Resolve(uri, out var msg);
        await profile.Should().NotBeNull();
        await msg.Should().BeEmpty();
        await profile!.Address.Should().BeEqualTo("104.16.230.132");
        await profile.Port.Should().BeEqualTo(443);
        await profile.Sni.Should().BeEqualTo("testing-years-whole-materials.trycloudflare.com");

        var gen = VeilwayFmt.GenerateCoreConfig(profile);
        await gen.Success.Should().BeTrue();
        var json = gen.Data?.ToString() ?? string.Empty;
        await json.Contains("\"transport\": \"ws\"").Should().BeTrue();
        await json.Contains("\"server\": \"104.16.230.132\"").Should().BeTrue();
        await json.Contains("\"transport_public_key\": \"hqXBtGWxlhIp8YA9gDxRXmmc1MclPBmShD+D22lRC00=\"").Should().BeTrue();
        await json.Contains("\"transport_secret\": \"mVlqbYYp0C2Cyt0EkQIqGOVjbamGj7oXIdEUVPiW/so=\"").Should().BeTrue();
    }
}
