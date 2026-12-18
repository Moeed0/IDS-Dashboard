import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { FingerprintTable, Services, serviceTags } from "./TlsFingerprints";
import type { TlsFingerprint } from "./api";

function row(services: TlsFingerprint["services"], known: TlsFingerprint["known_app"] = null): TlsFingerprint {
  return {
    device: "192.168.50.120", fingerprint: "t13d1516h2_8daaf6152771_02713d6af862", ja4: null, protocols: ["tls"],
    first_seen_ms: 0, last_seen_ms: 0, connections: 1, sites: services.flatMap((group) => group.sites),
    ja3: [], ja3s: [], alpn: [], app: null, note: null, devices: 1, known_app: known, services,
  };
}

describe("Services", () => {
  it("writes the program, then each service once as a tag with how many sites, the sites of no service last", () => {
    const html = renderToStaticMarkup(
      <Services
        row={row(
          [
            { name: "YouTube", sites: ["i.ytimg.com", "www.youtube.com", "a.googlevideo.com", "b.googlevideo.com"] },
            { name: null, sites: ["lab.local"] },
          ],
          { name: "Chromium Browser", source: "FoxIO's JA4+ mapping", malware: false },
        )}
      />,
    );

    expect(html.match(/Chromium Browser/g)).toHaveLength(1);
    expect(html.match(/YouTube/g)).toHaveLength(1);
    expect(html).toContain("from FoxIO&#x27;s JA4+ mapping");
    expect(html).toContain('YouTube <span class="open-count">4</span>');
    expect(html).toContain('other sites <span class="open-count">1</span>');
    expect(html).toContain('aria-expanded="false"');
    // The sites are listed only once a tag is clicked.
    expect(html).not.toContain("i.ytimg.com");
    expect(html.indexOf("Chromium Browser")).toBeLessThan(html.indexOf("YouTube"));
    expect(html.indexOf("YouTube")).toBeLessThan(html.indexOf("other sites"));
  });

  it("calls the sites of a service named the same as the program its sites", () => {
    const shown = { ...row([{ name: "WhatsApp", sites: ["web.whatsapp.com"] }, { name: null, sites: ["x.example"] }]), app: "whatsapp" };
    const html = renderToStaticMarkup(<Services row={shown} />);

    expect(html.match(/whatsapp/gi)).toHaveLength(1);
    expect(html).toContain("named in the lab");
    expect(serviceTags(shown)).toEqual([
      { label: "sites", sites: ["web.whatsapp.com"] },
      { label: "other sites", sites: ["x.example"] },
    ]);
  });

  it("warns under a name that may be wrong, and names the fingerprints of the same TLS library", () => {
    const doubt = "Its name says Chromium's network stack made it, but “Android apps” … one of these names is wrong.";
    const shown = {
      ...row([{ name: "Samsung", sites: ["dls.di.runestone.samsung.com"] }]),
      app: "Cronet (Chromium) in Android apps",
      name_doubts: [doubt],
      same_library: ["Android apps (the system's TLS)", "Call of Duty: Mobile", "Huawei system (HiCloud)", "Google apps"],
    };
    const html = renderToStaticMarkup(<Services row={shown} />);

    expect(html).toContain('<div class="warning name-doubt">');
    expect(html).toContain("one of these names is wrong.");
    expect(html).toContain(
      "Same TLS library as “Android apps (the system&#x27;s TLS)”, “Call of Duty: Mobile”, “Huawei system (HiCloud)” and 1 more",
    );
    expect(html.indexOf("Cronet")).toBeLessThan(html.indexOf("one of these names"));
    // None of either without them.
    const plain = renderToStaticMarkup(<Services row={row([{ name: null, sites: ["x.example"] }])} />);
    expect(plain).not.toContain("name-doubt");
    expect(plain).not.toContain("Same TLS library");
  });

  it("shows only a tag of the sites when no name is known", () => {
    const shown = row([{ name: null, sites: ["i.golootlo.pk"] }]);
    const html = renderToStaticMarkup(<Services row={shown} />);

    expect(html).not.toContain("<strong>");
    expect(serviceTags(shown)).toEqual([{ label: "sites", sites: ["i.golootlo.pk"] }]);
  });
});

describe("FingerprintTable", () => {
  it("tags the JA4, the JA3 and the protocol, with a tag for the other JA3s, and puts when it was first seen under the last", () => {
    const shown = {
      ...row([]),
      fingerprint: "q13d0312h3_55b375c5d22e_178839b6cec1",
      ja4: "q13d0312h3_55b375c5d22e_178839b6cec1",
      protocols: ["quic"],
      ja3: ["aaa", "bbb", "ccc"],
      alpn: ["h3"],
    };
    const html = renderToStaticMarkup(<FingerprintTable rows={[shown]} now={0} showDevice={false} />);

    expect(html).toContain('<span class="fp-tag" title="Its JA4">JA4</span>');
    expect(html).toContain("JA3</span>aaa");
    expect(html).toMatch(/aria-expanded="false"[^>]*>\+2<\/button>/);
    // The other two are listed only once their tag is clicked.
    expect(html).not.toContain("bbb");
    expect(html).toContain('<span class="fp-tag">QUIC</span>');
    expect(html).toContain("h3");
    expect(html).toContain("first ");
    expect(html.match(/<th[ >]/g)).toHaveLength(4);
  });

  it("tags a fingerprint that is a JA3 as one, with no second JA3 line", () => {
    const shown = { ...row([]), fingerprint: "ja3:abc123", ja3: ["abc123"] };
    const html = renderToStaticMarkup(<FingerprintTable rows={[shown]} now={0} showDevice={false} />);

    expect(html).toContain("JA3: Suricata gave no JA4");
    expect(html.match(/abc123/g)).toHaveLength(1);
    expect(html).not.toContain(">JA4<");
  });
});
