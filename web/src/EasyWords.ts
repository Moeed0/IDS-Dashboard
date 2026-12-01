// An alert in easy words, for the top of the alert panel: who sent what to
// whom, whether it stayed in the network, what the rule watches for, how
// serious the engine rates it and which engines saw the packet. Only what the
// alert and its rule say: no guess at whether it is a false alarm.
import { bareAddress, isPrivateAddress, NAMES, type AlertDetails, type DeviceName } from "./api";

/** Each class of rule (its classtype's description, as the engines write it)
 * in easy words: what the rule looks for. */
const CLASS_WORDS: Record<string, string> = {
  "a network trojan was detected": "signs of malware (a trojan)",
  "malware command and control activity detected": "malware talking to the server that controls it",
  "domain observed used for c2 detected": "malware talking to the server that controls it",
  "potentially bad traffic": "traffic that is often harmless, but can be a sign of trouble",
  "misc attack": "a known kind of attack",
  "generic protocol command decode": "a protocol used in an unusual or broken way",
  "potential corporate privacy violation": "traffic that may break a privacy or usage policy",
  "attempted administrator privilege gain": "an attempt to take full (admin) control of a device",
  "attempted user privilege gain": "an attempt to get user access to a device",
  "unsuccessful user privilege gain": "a failed attempt to get user access to a device",
  "successful administrator privilege gain": "a device being taken over with full (admin) control",
  "successful user privilege gain": "a device being taken over with user access",
  "detection of a network scan": "a device searching the network for other devices or open ports",
  "misc activity": "activity worth noting, not an attack by itself",
  "attempted information leak": "an attempt to get information that should stay private",
  "information leak": "information that should stay private being sent",
  "large scale information leak": "a lot of private information being sent",
  "not suspicious traffic": "normal traffic, logged only for information",
  "detection of a non-standard protocol or event": "an unusual protocol or event",
  "detection of a denial of service attack": "an attempt to overload a device so it stops working",
  "attempted denial of service": "an attempt to overload a device so it stops working",
  "denial of service": "a device being overloaded so it stops working",
  "web application attack": "an attack on a website or web app",
  "access to a potentially vulnerable web application": "use of a web app that may have a weakness",
  "crypto currency mining activity detected": "cryptocurrency mining",
  "exploit kit activity detected": "an exploit kit (a tool that attacks browsers)",
  "possibly unwanted program detected": "an unwanted program, such as adware",
  "possible social engineering attempted": "a trick to make a person do something unsafe, such as phishing",
  "successful credential theft detected": "a stolen password or login",
  "targeted malicious activity was detected": "a targeted attack",
  "device retrieving external ip address detected": "a device checking its public internet address",
  "a suspicious filename was detected": "a suspicious file name",
  "a suspicious string was detected": "suspicious text in the traffic",
  "executable code was detected": "program code inside the traffic",
  "a system call was detected": "a system command inside the traffic",
  "an attempted login using a suspicious username was detected": "a login with a suspicious user name",
  "attempt to login by a default username and password": "a login with a factory-default user name and password",
  "a client was using an unusual port": "a device using an unusual port",
  "a tcp connection was detected": "a TCP connection",
  "decode of an rpc query": "a remote procedure call (RPC) request",
  "generic icmp event": "an ICMP (ping-type) message",
  "inappropriate content was detected": "inappropriate content",
  "unknown traffic": "traffic it cannot name",
};

/** How serious, by severity (1 the most): the combined JSON's words
 * (ids/combined_detections.py SEVERITY_WORDS). */
const SERIOUS = ["", "critical", "medium", "low", "info only"];

function isBroadcast(address: string): boolean {
  return address === "255.255.255.255" || /^\d+\.\d+\.\d+\.255$/.test(address);
}

function isMulticast(address: string): boolean {
  const first = Number(address.split(".")[0]);
  return (address.includes(".") && first >= 224 && first <= 239) || /^ff[0-9a-f]{2}:/i.test(address);
}

function isLocal(address: string): boolean {
  return (
    isPrivateAddress(address) || isBroadcast(address) || isMulticast(address) || /^fe80:/i.test(address)
    || address === "0.0.0.0" || address === "::"
  );
}

/** One end of the traffic: "the Archer router (192.168.50.1)", "every device
 * on the network (broadcast)", "a server run by Google (142.250.181.14)". */
export function endWords(endpoint: string | null, who?: DeviceName | null): string {
  const address = bareAddress(endpoint);
  if (!address) return "an unknown address";
  if (who?.kind === "given") return `${who.name} (${address})`;
  if (isBroadcast(address)) return `every device on the network (broadcast to ${address})`;
  if (isMulticast(address)) return `the devices on the network that listen to ${address} (multicast)`;
  if (address === "0.0.0.0" || address === "::") return "a device that has no address yet";
  if (isLocal(address)) return `a device on your network (${address})`;
  if (who?.kind === "owner") return `a server run by ${who.name} (${address})`;
  return `a server on the internet (${address})`;
}

/** The alert in a few short sentences of easy words. */
export function easyWords(data: Pick<AlertDetails, "alert" | "connection">): string[] {
  const { alert, connection } = data;
  const sentences: string[] = [];
  const protocol = alert.protocol ? `${alert.protocol} ` : "";
  sentences.push(
    `${capital(endWords(alert.src, alert.src_name))} sent ${protocol}traffic to ${endWords(alert.dst, alert.dst_name)}.`,
  );

  // What the traffic is: the same order as the App / Traffic column.
  if (alert.names) {
    const probably = alert.names_source === "IP" ? "probably " : "";
    sentences.push(`It is ${probably}for ${alert.names}.`);
  } else if (alert.app) {
    sentences.push(`Snort recognised the app as ${alert.app}.`);
  } else if (alert.lan) {
    sentences.push(`It is ${alert.lan} traffic.`);
  }
  if (connection?.program?.malware) {
    sentences.push(`Warning: the program that made this connection matches known malware (${connection.program.name}).`);
  }

  const source = bareAddress(alert.src);
  const destination = bareAddress(alert.dst);
  if (source && destination) {
    sentences.push(
      isLocal(source) && isLocal(destination)
        ? "This traffic stayed inside your network."
        : "This traffic went between your network and the internet.",
    );
  }

  const message = (alert.message ?? "").trim();
  if (alert.engine === "snort" && (alert.gid ?? 1) !== 1) {
    sentences.push(
      `This alert comes from Snort's own checks, not from a rule file. Snort says: ${message.replace(/^\([\w.-]+\)\s*/, "")}.`,
    );
  } else if (alert.engine === "suricata" && /^SURICATA /.test(message)) {
    sentences.push(`This alert comes from Suricata's own checks. Suricata says: ${message.replace(/^SURICATA /, "")}.`);
  } else if (alert.class) {
    const words = CLASS_WORDS[alert.class.toLowerCase()] ?? `traffic of the kind “${alert.class}”`;
    sentences.push(`The rule looks for ${words}.`);
  }

  if (SERIOUS[alert.severity]) {
    sentences.push(`How serious, as the engine rates it: ${SERIOUS[alert.severity]} (level ${alert.severity} of 4; 1 is the most serious).`);
  }
  const engine = NAMES[alert.engine] ?? alert.engine;
  const other = alert.engine === "snort" ? NAMES.suricata : NAMES.snort;
  sentences.push(
    alert.both ? `Both ${engine} and ${other} alerted on this packet.` : `Only ${engine} alerted on this packet.`,
  );
  return sentences;
}

function capital(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
