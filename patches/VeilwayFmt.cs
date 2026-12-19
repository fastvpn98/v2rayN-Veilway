using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ServiceLib.Handler.Fmt;

public class VeilwayFmt : BaseFmt
{
    public const int DefaultPreSocksPort = 10818;

    private static readonly JsonSerializerOptions _jsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static string NormalizeBase64Key(string raw)
    {
        return raw.Trim().Replace(' ', '+');
    }

    public static List<(ProfileItem Profile, string ConfigJson)> ResolveBatch(string strData, string subid, bool isSub)
    {
        var results = new List<(ProfileItem, string)>();
        if (strData.IsNullOrEmpty())
        {
            return results;
        }

        var lines = strData.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (!line.StartsWith(Global.VeilwayProtocolShare, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (TryResolveOne(line, out var profile, out var configJson) && profile != null && configJson.IsNotEmpty())
            {
                profile.Subid = subid;
                profile.IsSub = isSub;
                results.Add((profile, configJson));
            }
        }
        return results;
    }

    public static bool TryResolveOne(string rawUri, out ProfileItem? profile, out string configJson)
    {
        profile = null;
        configJson = string.Empty;

        if (!rawUri.StartsWith(Global.VeilwayProtocolShare, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Parse manually before '@' so unencoded base64 '/' in private_key still parses cleanly
        var rest = rawUri[Global.VeilwayProtocolShare.Length..];
        var hashIdx = rest.IndexOf('#');
        var remark = string.Empty;
        if (hashIdx >= 0)
        {
            remark = Utils.UrlDecode(rest[(hashIdx + 1)..]);
            rest = rest[..hashIdx];
        }

        var queryIdx = rest.IndexOf('?');
        var queryPart = string.Empty;
        if (queryIdx >= 0)
        {
            queryPart = rest[queryIdx..];
            rest = rest[..queryIdx];
        }

        var atIdx = rest.LastIndexOf('@');
        if (atIdx <= 0)
        {
            return false;
        }

        var privateKey = NormalizeBase64Key(Utils.UrlDecode(rest[..atIdx]));
        var hostPort = rest[(atIdx + 1)..].Trim().TrimEnd('/');
        if (privateKey.IsNullOrEmpty() || hostPort.IsNullOrEmpty())
        {
            return false;
        }

        var query = Utils.ParseQueryString(queryPart);
        var scheme = GetQueryDecoded(query, "scheme");
        if (scheme.IsNullOrEmpty())
        {
            scheme = "wss";
        }

        var path = GetQueryDecoded(query, "path");
        if (path.IsNullOrEmpty())
        {
            path = "/wg";
        }
        else if (!path.StartsWith('/'))
        {
            path = "/" + path;
        }

        var publicKey = NormalizeBase64Key(GetQueryDecoded(query, "pbk"));
        if (publicKey.IsNullOrEmpty())
        {
            publicKey = NormalizeBase64Key(GetQueryDecoded(query, "publickey"));
        }
        if (publicKey.IsNullOrEmpty())
        {
            return false;
        }

        var presharedKey = NormalizeBase64Key(GetQueryDecoded(query, "psk"));
        var address = GetQueryDecoded(query, "addr");
        if (address.IsNullOrEmpty())
        {
            address = GetQueryDecoded(query, "address");
        }
        if (address.IsNullOrEmpty())
        {
            address = "10.77.0.2/32";
        }

        var dialIp = GetQueryDecoded(query, "dial_ip");
        var sni = GetQueryDecoded(query, "sni");
        var dnsRaw = GetQueryDecoded(query, "dns");
        var dnsList = dnsRaw.IsNotEmpty()
            ? dnsRaw.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x.IsNotEmpty()).ToList()
            : ["1.1.1.1", "8.8.8.8"];

        var mtu = int.TryParse(GetQueryDecoded(query, "mtu"), out var mtuVal) && mtuVal > 0 ? mtuVal : 1280;
        var keepalive = int.TryParse(GetQueryDecoded(query, "keepalive"), out var kaVal) && kaVal > 0 ? kaVal : 25;
        var preSocksPort = int.TryParse(GetQueryDecoded(query, "socks_port"), out var spVal) && spVal is > 1024 and <= 65535
            ? spVal
            : DefaultPreSocksPort;
        var insecureStr = GetQueryDecoded(query, "insecure");
        var insecure = insecureStr.Equals("1", StringComparison.OrdinalIgnoreCase)
            || insecureStr.Equals("true", StringComparison.OrdinalIgnoreCase);

        // Strip default :443 on wss or :80 on ws for clean Host header
        var cleanHostPort = hostPort;
        if (scheme.Equals("wss", StringComparison.OrdinalIgnoreCase) && cleanHostPort.EndsWith(":443", StringComparison.Ordinal))
        {
            cleanHostPort = cleanHostPort[..^4];
        }
        else if (scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) && cleanHostPort.EndsWith(":80", StringComparison.Ordinal))
        {
            cleanHostPort = cleanHostPort[..^3];
        }

        var wsUrl = $"{scheme}://{cleanHostPort}{path}";

        var jsonObj = new JsonObject
        {
            ["ws_url"] = wsUrl,
            ["private_key"] = privateKey,
            ["public_key"] = publicKey,
            ["address"] = address,
            ["dns"] = new JsonArray(dnsList.Select(d => JsonValue.Create(d)).ToArray()),
            ["mtu"] = mtu,
            ["keepalive"] = keepalive,
            ["listen"] = $"{Global.Loopback}:{preSocksPort}",
            ["log_level"] = "info",
        };
        if (dialIp.IsNotEmpty())
        {
            jsonObj["dial_ip"] = dialIp;
        }
        if (sni.IsNotEmpty())
        {
            jsonObj["sni"] = sni;
        }
        if (presharedKey.IsNotEmpty())
        {
            jsonObj["preshared_key"] = presharedKey;
        }
        if (insecure)
        {
            jsonObj["insecure"] = true;
        }

        configJson = jsonObj.ToJsonString(_jsonOpts);

        var hostOnly = hostPort;
        var portNum = scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) ? 80 : 443;
        var colonIdx = hostPort.LastIndexOf(':');
        if (colonIdx > 0 && int.TryParse(hostPort[(colonIdx + 1)..], out var parsedPort))
        {
            hostOnly = hostPort[..colonIdx];
            portNum = parsedPort;
        }

        profile = new ProfileItem
        {
            ConfigType = EConfigType.Custom,
            CoreType = ECoreType.veilway,
            PreSocksPort = preSocksPort,
            DisplayLog = true,
            Port = portNum,
            Remarks = remark.IsNotEmpty() ? remark : $"Veilway-{hostOnly}",
        };
        return true;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null || item.ConfigType != EConfigType.Custom || item.CoreType != ECoreType.veilway)
        {
            return null;
        }

        var path = item.Address;
        if (!File.Exists(path))
        {
            path = Utils.GetConfigPath(path);
        }
        if (!File.Exists(path))
        {
            return null;
        }

        var node = JsonNode.Parse(File.ReadAllText(path)) as JsonObject;
        if (node == null)
        {
            return null;
        }

        var wsUrl = node["ws_url"]?.GetValue<string>() ?? string.Empty;
        var privKey = node["private_key"]?.GetValue<string>() ?? string.Empty;
        var pubKey = node["public_key"]?.GetValue<string>() ?? string.Empty;
        var address = node["address"]?.GetValue<string>() ?? "10.77.0.2/32";
        var dialIp = node["dial_ip"]?.GetValue<string>() ?? string.Empty;
        var sni = node["sni"]?.GetValue<string>() ?? string.Empty;
        var psk = node["preshared_key"]?.GetValue<string>() ?? string.Empty;
        var mtu = node["mtu"]?.GetValue<int>() ?? 1280;
        var keepalive = node["keepalive"]?.GetValue<int>() ?? 25;
        var insecure = node["insecure"]?.GetValue<bool>() ?? false;

        if (!Uri.TryCreate(wsUrl, UriKind.Absolute, out var u) || privKey.IsNullOrEmpty() || pubKey.IsNullOrEmpty())
        {
            return null;
        }

        var q = new List<string>
        {
            $"path={Utils.UrlEncode(u.AbsolutePath)}",
            $"pbk={Utils.UrlEncode(pubKey)}",
            $"addr={Utils.UrlEncode(address)}",
            $"mtu={mtu}",
        };
        if (dialIp.IsNotEmpty())
        {
            q.Add($"dial_ip={Utils.UrlEncode(dialIp)}");
        }
        if (sni.IsNotEmpty())
        {
            q.Add($"sni={Utils.UrlEncode(sni)}");
        }
        if (psk.IsNotEmpty())
        {
            q.Add($"psk={Utils.UrlEncode(psk)}");
        }
        if (keepalive != 25)
        {
            q.Add($"keepalive={keepalive}");
        }
        if (insecure)
        {
            q.Add("insecure=1");
        }
        if (!u.Scheme.Equals("wss", StringComparison.OrdinalIgnoreCase))
        {
            q.Add($"scheme={Utils.UrlEncode(u.Scheme)}");
        }
        if (node["dns"] is JsonArray dnsArr && dnsArr.Count > 0)
        {
            var dnsStr = string.Join(",", dnsArr.Select(x => x?.GetValue<string>()).Where(x => x.IsNotEmpty()));
            if (dnsStr.IsNotEmpty())
            {
                q.Add($"dns={Utils.UrlEncode(dnsStr)}");
            }
        }

        var port = u.IsDefaultPort ? (u.Scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) ? 80 : 443) : u.Port;
        var remark = item.Remarks.IsNotEmpty() ? "#" + Utils.UrlEncode(item.Remarks) : string.Empty;
        return $"{Global.VeilwayProtocolShare}{Utils.UrlEncode(privKey)}@{u.Host}:{port}?{string.Join("&", q)}{remark}";
    }
}
