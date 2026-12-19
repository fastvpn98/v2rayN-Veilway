using ServiceLib.Enums;
using ServiceLib.Handler.Fmt;

namespace ServiceLib.Tests.Fmt;

public class VeilwayFmtTests
{
    [Test]
    public async Task TryResolveOne_ValidVwgUri_ParsesAndGeneratesValidJson()
    {
        var uri = "vwg://kAX1dGqURNwFekvtE%2BQGylVncstyLYjM7SaonQC93nU%3D@carmen-october-aware-automation.trycloudflare.com:443?path=%2Fwg&pbk=6mies2TrHu6k7%2B2bVhgWP8kkLwyl2ZJcefS0dnEJJx0%3D&addr=10.77.0.2%2F32&mtu=1280&dial_ip=162.159.135.42&dns=1.1.1.1,8.8.8.8#Iran-Veilway-Bridge";

        var ok = VeilwayFmt.TryResolveOne(uri, out var profile, out var json);

        await ok.Should().BeTrue();
        await profile.Should().NotBeNull();
        await profile!.ConfigType.Should().BeEqualTo(EConfigType.Custom);
        await profile.CoreType.Should().BeEqualTo(ECoreType.veilway);
        await profile.PreSocksPort.Should().BeEqualTo(VeilwayFmt.DefaultPreSocksPort);
        await profile.Remarks.Should().BeEqualTo("Iran-Veilway-Bridge");
        await json.Contains("\"ws_url\": \"wss://carmen-october-aware-automation.trycloudflare.com/wg\"").Should().BeTrue();
        await json.Contains("\"dial_ip\": \"162.159.135.42\"").Should().BeTrue();
        await json.Contains("\"private_key\": \"kAX1dGqURNwFekvtE+QGylVncstyLYjM7SaonQC93nU=\"").Should().BeTrue();
        await json.Contains("\"public_key\": \"6mies2TrHu6k7+2bVhgWP8kkLwyl2ZJcefS0dnEJJx0=\"").Should().BeTrue();
        await json.Contains("\"listen\": \"127.0.0.1:10818\"").Should().BeTrue();
    }

    [Test]
    public async Task TryResolveOne_UnencodedSlashInPrivateKey_StillParses()
    {
        var uri = "vwg://MIH/IdctcfEn0EdCRyYHXy/n1fNku9XwhO5qEA/FnX0=@example.trycloudflare.com:443?path=/wg&pbk=qrUS6e9KxPn9bk6QtLYKWS/+3UOfpZtURrD+MoCeogk=#TestSlash";

        var ok = VeilwayFmt.TryResolveOne(uri, out var profile, out var json);

        await ok.Should().BeTrue();
        await profile.Should().NotBeNull();
        await json.Contains("\"private_key\": \"MIH/IdctcfEn0EdCRyYHXy/n1fNku9XwhO5qEA/FnX0=\"").Should().BeTrue();
        await json.Contains("\"public_key\": \"qrUS6e9KxPn9bk6QtLYKWS/+3UOfpZtURrD+MoCeogk=\"").Should().BeTrue();
    }
}
