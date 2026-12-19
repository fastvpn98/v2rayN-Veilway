using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ServiceLib.Handler.Fmt;

public class VeilwayFmt : BaseFmt
{
    public const int DefaultPreSocksPort = 10818;
    public const string DefaultTransport = "wg-ws";

    private static readonly JsonSerializerOptions _jsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static string NormalizeBase64Key(string raw)
    {
        return raw.Trim().Replace(' ', '+');
    }

    private static string NormalizePath(string path, string transport)
    {
        var p = path.Trim();
        if (p.IsNullOrEmpty())
        {
            return transport.Equals("wg-ws", StringComparison.OrdinalIgnoreCase) ? "/wg" : "/veilway-ws-tunnel";
        }
        return p.StartsWith('/') ? p : "/" + p;
    }

    private static int DefaultPortForTransport(string transport, string scheme)
    {
        if (scheme.Equals("ws", StringComparison.OrdinalIgnoreCase))
        {
            return 80;
        }
        return transport.ToLowerInvariant() switch
        {
            "udp" or "udp-obfs" => 51820,
            "ws-plain" => 80,
            _ => 443,
        };
    }

    public static bool IsVeilwaySubLink(string? line)
    {
        var s = line?.Trim() ?? string.Empty;
        if (s.IsNullOrEmpty())
        {
            return false;
        }
        if (s.StartsWith(Global.VeilwaySubProtocolShare, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (s.StartsWith(Global.HttpsProtocol, StringComparison.OrdinalIgnoreCase)
            && s.Contains("#v1.", StringComparison.Ordinal))
        {
            return true;
        }
        return false;
    }

    public static async Task<List<string>> ResolveSubscriptionAsync(string subUri, CancellationToken ct = default)
    {
        var results = new List<string>();
        var trimmed = subUri?.Trim() ?? string.Empty;
        if (!IsVeilwaySubLink(trimmed))
        {
            return results;
        }

        try
        {
            var coreInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.veilway);
            var fileName = CoreInfoManager.Instance.GetCoreExecFile(coreInfo, out var errMsg);
            if (fileName.IsNullOrEmpty())
            {
                Logging.SaveLog($"VeilwayFmt.ResolveSubscriptionAsync: {errMsg}");
                NoticeManager.Instance.Enqueue(errMsg);
                return results;
            }

            var vaultPath = Utils.GetBinConfigPath("veilway_vault.json");
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                WorkingDirectory = Utils.GetBinConfigPath(),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("resolve-sub");
            psi.ArgumentList.Add(trimmed);
            psi.ArgumentList.Add("--vault");
            psi.ArgumentList.Add(vaultPath);

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return results;
            }

            using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(linkedCts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(linkedCts.Token);

            try
            {
                await proc.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(true); } catch { }
                Logging.SaveLog("VeilwayFmt.ResolveSubscriptionAsync: timed out resolving Veilway subscription");
                NoticeManager.Instance.Enqueue("Veilway subscription timed out");
                return results;
            }

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);

            foreach (var rawLine in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.Trim();
                if (line.StartsWith(Global.VeilwayProtocolShare, StringComparison.OrdinalIgnoreCase))
                {
                    results.Add(line);
                }
            }

            if (results.Count == 0 && stderr.IsNotEmpty())
            {
                var briefErr = stderr.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? stderr;
                Logging.SaveLog($"VeilwayFmt.ResolveSubscriptionAsync failed (code {proc.ExitCode}): {stderr}");
                NoticeManager.Instance.Enqueue($"Veilway import failed: {briefErr}");
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog("VeilwayFmt.ResolveSubscriptionAsync", ex);
            NoticeManager.Instance.Enqueue($"Veilway import error: {ex.Message}");
        }

        return results;
    }

    public static ProfileItem? Resolve(string strData, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var rawUri = strData.TrimEx();
        if (!rawUri.StartsWith(Global.VeilwayProtocolShare, StringComparison.OrdinalIgnoreCase))
        {
            return null;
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
            return null;
        }

        var privateKey = NormalizeBase64Key(Utils.UrlDecode(rest[..atIdx]));
        var hostPort = rest[(atIdx + 1)..].Trim().TrimEnd('/');
        if (privateKey.IsNullOrEmpty() || hostPort.IsNullOrEmpty())
        {
            return null;
        }

        var query = Utils.ParseQueryString(queryPart);
        var scheme = GetQueryDecoded(query, "scheme");
        var transport = GetQueryDecoded(query, "transport").Trim().ToLowerInvariant();
        if (transport.IsNullOrEmpty())
        {
            transport = GetQueryDecoded(query, "type").Trim().ToLowerInvariant();
        }
        if (transport.IsNullOrEmpty())
        {
            transport = DefaultTransport;
        }

        var publicKey = NormalizeBase64Key(GetQueryDecoded(query, "pbk"));
        if (publicKey.IsNullOrEmpty())
        {
            publicKey = NormalizeBase64Key(GetQueryDecoded(query, "publickey"));
        }
        if (publicKey.IsNullOrEmpty())
        {
            return null;
        }

        var presharedKey = NormalizeBase64Key(GetQueryDecoded(query, "psk"));
        var transportPublicKey = NormalizeBase64Key(GetQueryDecoded(query, "tpk"));
        if (transportPublicKey.IsNullOrEmpty())
        {
            transportPublicKey = NormalizeBase64Key(GetQueryDecoded(query, "transport_public_key"));
        }
        var transportSecret = NormalizeBase64Key(GetQueryDecoded(query, "secret"));
        if (transportSecret.IsNullOrEmpty())
        {
            transportSecret = NormalizeBase64Key(GetQueryDecoded(query, "transport_secret"));
        }

        var tunnelAddr = GetQueryDecoded(query, "addr");
        if (tunnelAddr.IsNullOrEmpty())
        {
            tunnelAddr = GetQueryDecoded(query, "address");
        }
        if (tunnelAddr.IsNullOrEmpty())
        {
            tunnelAddr = "10.77.0.2/32";
        }

        var dialIp = GetQueryDecoded(query, "dial_ip").Trim();
        var hostParam = GetQueryDecoded(query, "host").Trim();
        var sniParam = GetQueryDecoded(query, "sni").Trim();
        var pathParam = GetQueryDecoded(query, "path").Trim();
        var cookie = GetQueryDecoded(query, "cookie").Trim();
        var shape = GetQueryDecoded(query, "shape").Trim();
        var pins = GetQueryDecoded(query, "pins").Trim();
        var http2 = GetQueryDecoded(query, "http2").Trim().ToLowerInvariant();
        if (http2.IsNullOrEmpty())
        {
            http2 = "fetch";
        }

        var dnsRaw = GetQueryDecoded(query, "dns").Trim();
        if (dnsRaw.IsNullOrEmpty())
        {
            dnsRaw = "1.1.1.1, 8.8.8.8";
        }

        var mtu = int.TryParse(GetQueryDecoded(query, "mtu"), out var mtuVal) && mtuVal > 0 ? mtuVal : 1280;
        var keepalive = int.TryParse(GetQueryDecoded(query, "keepalive"), out var kaVal) && kaVal > 0 ? kaVal : 25;
        var preSocksPort = int.TryParse(GetQueryDecoded(query, "socks_port"), out var spVal) && spVal is > 1024 and <= 65535
            ? spVal
            : DefaultPreSocksPort;

        var insecureStr = GetQueryDecoded(query, "insecure");
        var insecure = insecureStr.Equals("1", StringComparison.OrdinalIgnoreCase)
            || insecureStr.Equals("true", StringComparison.OrdinalIgnoreCase);

        var selfSignedStr = GetQueryDecoded(query, "self_signed");
        var selfSigned = selfSignedStr.Equals("1", StringComparison.OrdinalIgnoreCase)
            || selfSignedStr.Equals("true", StringComparison.OrdinalIgnoreCase);

        // Split hostPort safely (supports IPv6 [::1]:443 and host:port)
        var hostOnly = hostPort;
        var portNum = DefaultPortForTransport(transport, scheme);
        if (hostPort.StartsWith('['))
        {
            var closeIdx = hostPort.IndexOf(']');
            if (closeIdx > 1)
            {
                hostOnly = hostPort[1..closeIdx];
                if (closeIdx + 2 < hostPort.Length && hostPort[closeIdx + 1] == ':'
                    && int.TryParse(hostPort[(closeIdx + 2)..], out var v6Port))
                {
                    portNum = v6Port;
                }
            }
        }
        else
        {
            var colonIdx = hostPort.LastIndexOf(':');
            if (colonIdx > 0 && int.TryParse(hostPort[(colonIdx + 1)..], out var parsedPort))
            {
                hostOnly = hostPort[..colonIdx];
                portNum = parsedPort;
            }
        }

        // If dial_ip is provided (e.g. Clean Cloudflare IP), place it in Address so the user can edit it directly!
        string serverAddress;
        string finalHost;
        string finalSni;
        if (dialIp.IsNotEmpty())
        {
            serverAddress = dialIp;
            finalHost = hostParam.IsNotEmpty() ? hostParam : hostOnly;
            finalSni = sniParam.IsNotEmpty() ? sniParam : hostOnly;
        }
        else
        {
            serverAddress = hostOnly;
            finalHost = hostParam;
            finalSni = sniParam;
        }

        var finalPath = transport is "udp" or "udp-obfs" or "faketls"
            ? pathParam
            : NormalizePath(pathParam, transport);

        var profile = new ProfileItem
        {
            ConfigType = EConfigType.Veilway,
            CoreType = ECoreType.veilway,
            Address = serverAddress,
            Port = portNum,
            Password = privateKey,
            Sni = finalSni,
            AllowInsecure = insecure ? Global.StringTrue : Global.StringFalse,
            PreSocksPort = preSocksPort,
            DisplayLog = true,
            Network = transport,
            Remarks = remark.IsNotEmpty() ? remark : $"Veilway-{transport}-{hostOnly}",
        };

        profile.SetProtocolExtra(new ProtocolExtraItem
        {
            WgPublicKey = publicKey,
            WgPresharedKey = presharedKey.NullIfEmpty(),
            WgInterfaceAddress = tunnelAddr,
            WgMtu = mtu,
            WgDns = dnsRaw,
            VeilwayTransport = transport,
            VeilwayHost = finalHost.NullIfEmpty(),
            VeilwayPath = finalPath.NullIfEmpty(),
            VeilwayTransportPublicKey = transportPublicKey.NullIfEmpty(),
            VeilwayTransportSecret = transportSecret.NullIfEmpty(),
            VeilwayCookie = cookie.NullIfEmpty(),
            VeilwayShape = shape.NullIfEmpty(),
            VeilwayPins = pins.NullIfEmpty(),
            VeilwayHttp2 = http2,
            VeilwaySelfSigned = selfSigned ? true : null,
            VeilwayKeepalive = keepalive,
        });

        msg = string.Empty;
        return profile;
    }

    public static RetResult GenerateCoreConfig(ProfileItem node)
    {
        var ret = new RetResult();
        try
        {
            if (node == null)
            {
                ret.Msg = ResUI.CheckServerSettings;
                return ret;
            }

            var extra = node.GetProtocolExtra();
            var transport = extra.VeilwayTransport?.Trim().ToLowerInvariant();
            if (transport.IsNullOrEmpty())
            {
                transport = DefaultTransport;
            }

            var server = node.Address?.Trim() ?? string.Empty;
            var port = node.Port is > 0 and <= 65535 ? node.Port : DefaultPortForTransport(transport, string.Empty);
            var privateKey = NormalizeBase64Key(node.Password ?? string.Empty);
            var publicKey = NormalizeBase64Key(extra.WgPublicKey ?? string.Empty);
            var presharedKey = NormalizeBase64Key(extra.WgPresharedKey ?? string.Empty);
            var transportPublicKey = NormalizeBase64Key(extra.VeilwayTransportPublicKey ?? string.Empty);
            var transportSecret = NormalizeBase64Key(extra.VeilwayTransportSecret ?? string.Empty);

            if (server.IsNullOrEmpty() || privateKey.IsNullOrEmpty() || publicKey.IsNullOrEmpty())
            {
                ret.Msg = ResUI.CheckServerSettings;
                return ret;
            }

            var preSocksPort = node.PreSocksPort is > 0 and <= 65535
                ? node.PreSocksPort.Value
                : DefaultPreSocksPort;

            var tunnelAddr = extra.WgInterfaceAddress?.Trim();
            if (tunnelAddr.IsNullOrEmpty())
            {
                tunnelAddr = "10.77.0.2/32";
            }

            var dnsList = (extra.WgDns ?? "1.1.1.1, 8.8.8.8")
                .Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim())
                .Where(x => x.IsNotEmpty())
                .ToList();
            if (dnsList.Count == 0)
            {
                dnsList = ["1.1.1.1", "8.8.8.8"];
            }

            var mtu = extra.WgMtu is > 0 ? extra.WgMtu.Value : 1280;
            var keepalive = extra.VeilwayKeepalive is > 0 ? extra.VeilwayKeepalive.Value : 25;

            var jsonObj = new JsonObject
            {
                ["transport"] = transport,
                ["server"] = server,
                ["port"] = port,
                ["private_key"] = privateKey,
                ["public_key"] = publicKey,
                ["tunnel_address"] = tunnelAddr,
                ["dns"] = new JsonArray(dnsList.Select(d => JsonValue.Create(d)).ToArray()),
                ["mtu"] = mtu,
                ["keepalive"] = keepalive,
                ["listen"] = $"{Global.Loopback}:{preSocksPort}",
                ["log_level"] = "info",
            };

            if (extra.VeilwayHost.IsNotEmpty())
            {
                jsonObj["host"] = extra.VeilwayHost.Trim();
            }
            if (node.Sni.IsNotEmpty())
            {
                jsonObj["sni"] = node.Sni.Trim();
            }
            if (extra.VeilwayPath.IsNotEmpty())
            {
                jsonObj["path"] = NormalizePath(extra.VeilwayPath, transport);
            }
            else if (transport is "wg-ws" or "ws" or "ws-plain" or "tls" or "fronted" or "fronted-shaped")
            {
                jsonObj["path"] = NormalizePath(string.Empty, transport);
            }
            if (presharedKey.IsNotEmpty())
            {
                jsonObj["preshared_key"] = presharedKey;
            }
            if (transportPublicKey.IsNotEmpty())
            {
                jsonObj["transport_public_key"] = transportPublicKey;
            }
            if (transportSecret.IsNotEmpty())
            {
                jsonObj["transport_secret"] = transportSecret;
            }
            if (extra.VeilwayCookie.IsNotEmpty())
            {
                jsonObj["cookie"] = extra.VeilwayCookie.Trim();
            }
            if (extra.VeilwayShape.IsNotEmpty())
            {
                jsonObj["shape"] = extra.VeilwayShape.Trim();
            }
            if (extra.VeilwayHttp2.IsNotEmpty())
            {
                jsonObj["http2"] = extra.VeilwayHttp2.Trim().ToLowerInvariant();
            }
            if (extra.VeilwayPins.IsNotEmpty())
            {
                var pinArr = extra.VeilwayPins
                    .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                    .Select(x => x.Trim())
                    .Where(x => x.IsNotEmpty())
                    .Select(x => JsonValue.Create(x))
                    .ToArray();
                if (pinArr.Length > 0)
                {
                    jsonObj["pins"] = new JsonArray(pinArr);
                }
            }
            if (extra.VeilwaySelfSigned == true)
            {
                jsonObj["self_signed"] = true;
            }
            if (node.GetAllowInsecure())
            {
                jsonObj["insecure"] = true;
            }

            ret.Data = jsonObj.ToJsonString(_jsonOpts);
            ret.Success = true;
            ret.Msg = string.Format(ResUI.SuccessfulConfiguration, "");
            return ret;
        }
        catch (Exception ex)
        {
            Logging.SaveLog("VeilwayFmt", ex);
            ret.Msg = ResUI.FailedGenDefaultConfiguration;
            return ret;
        }
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }

        if (item.ConfigType == EConfigType.Custom && item.CoreType == ECoreType.veilway)
        {
            return LegacyCustomToUri(item);
        }

        if (item.ConfigType != EConfigType.Veilway)
        {
            return null;
        }

        var extra = item.GetProtocolExtra();
        var privKey = item.Password?.Trim() ?? string.Empty;
        var pubKey = extra.WgPublicKey?.Trim() ?? string.Empty;
        var server = item.Address?.Trim() ?? string.Empty;
        if (privKey.IsNullOrEmpty() || pubKey.IsNullOrEmpty() || server.IsNullOrEmpty())
        {
            return null;
        }

        var transport = extra.VeilwayTransport?.Trim().ToLowerInvariant();
        if (transport.IsNullOrEmpty())
        {
            transport = DefaultTransport;
        }
        var port = item.Port is > 0 and <= 65535 ? item.Port : DefaultPortForTransport(transport, string.Empty);

        var q = new List<string>
        {
            $"transport={Utils.UrlEncode(transport)}",
            $"pbk={Utils.UrlEncode(pubKey)}",
        };

        if (extra.VeilwayHost.IsNotEmpty())
        {
            q.Add($"host={Utils.UrlEncode(extra.VeilwayHost.Trim())}");
        }
        if (item.Sni.IsNotEmpty())
        {
            q.Add($"sni={Utils.UrlEncode(item.Sni.Trim())}");
        }
        if (extra.VeilwayPath.IsNotEmpty())
        {
            q.Add($"path={Utils.UrlEncode(extra.VeilwayPath.Trim())}");
        }
        if (extra.WgPresharedKey.IsNotEmpty())
        {
            q.Add($"psk={Utils.UrlEncode(extra.WgPresharedKey.Trim())}");
        }
        if (extra.VeilwayTransportPublicKey.IsNotEmpty())
        {
            q.Add($"tpk={Utils.UrlEncode(extra.VeilwayTransportPublicKey.Trim())}");
        }
        if (extra.VeilwayTransportSecret.IsNotEmpty())
        {
            q.Add($"secret={Utils.UrlEncode(extra.VeilwayTransportSecret.Trim())}");
        }
        if (extra.WgInterfaceAddress.IsNotEmpty())
        {
            q.Add($"addr={Utils.UrlEncode(extra.WgInterfaceAddress.Trim())}");
        }
        if (extra.WgMtu is > 0 && extra.WgMtu != 1280)
        {
            q.Add($"mtu={extra.WgMtu.Value}");
        }
        if (extra.WgDns.IsNotEmpty())
        {
            q.Add($"dns={Utils.UrlEncode(extra.WgDns.Trim())}");
        }
        if (extra.VeilwayKeepalive is > 0 && extra.VeilwayKeepalive != 25)
        {
            q.Add($"keepalive={extra.VeilwayKeepalive.Value}");
        }
        if (extra.VeilwayHttp2.IsNotEmpty() && !extra.VeilwayHttp2.Equals("fetch", StringComparison.OrdinalIgnoreCase))
        {
            q.Add($"http2={Utils.UrlEncode(extra.VeilwayHttp2.Trim())}");
        }
        if (extra.VeilwayShape.IsNotEmpty())
        {
            q.Add($"shape={Utils.UrlEncode(extra.VeilwayShape.Trim())}");
        }
        if (extra.VeilwayCookie.IsNotEmpty())
        {
            q.Add($"cookie={Utils.UrlEncode(extra.VeilwayCookie.Trim())}");
        }
        if (extra.VeilwayPins.IsNotEmpty())
        {
            q.Add($"pins={Utils.UrlEncode(extra.VeilwayPins.Trim())}");
        }
        if (extra.VeilwaySelfSigned == true)
        {
            q.Add("self_signed=1");
        }
        if (item.GetAllowInsecure())
        {
            q.Add("insecure=1");
        }
        if (item.PreSocksPort is > 0 and <= 65535 && item.PreSocksPort != DefaultPreSocksPort)
        {
            q.Add($"socks_port={item.PreSocksPort.Value}");
        }

        var hostPart = server.Contains(':') && !server.StartsWith('[') ? $"[{server}]" : server;
        var remark = item.Remarks.IsNotEmpty() ? "#" + Utils.UrlEncode(item.Remarks) : string.Empty;
        return $"{Global.VeilwayProtocolShare}{Utils.UrlEncode(privKey)}@{hostPart}:{port}?{string.Join("&", q)}{remark}";
    }

    private static string? LegacyCustomToUri(ProfileItem item)
    {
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
            "transport=wg-ws",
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
        var port = u.IsDefaultPort ? (u.Scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) ? 80 : 443) : u.Port;
        var remark = item.Remarks.IsNotEmpty() ? "#" + Utils.UrlEncode(item.Remarks) : string.Empty;
        return $"{Global.VeilwayProtocolShare}{Utils.UrlEncode(privKey)}@{u.Host}:{port}?{string.Join("&", q)}{remark}";
    }
}
