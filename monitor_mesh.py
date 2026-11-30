#!/usr/bin/env python3

import argparse
import csv
import os
import re
import subprocess
from collections import deque
from datetime import datetime


###########################################################
# Configuration
###########################################################

LOSS_WINDOW = 50
PING_TIMEOUT = 2


###########################################################
# Functions
###########################################################

def is_valid_ipv4(ip_address):
    """Return True if ip_address is a valid IPv4 address."""

    ipv4_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"

    if not re.match(ipv4_pattern, ip_address):
        return False

    octets = ip_address.split(".")

    for octet in octets:
        if not 0 <= int(octet) <= 255:
            return False

    return True


def normalise_mac(mac_address):
    """Normalise a MAC address for comparison."""

    return mac_address.strip().lower().replace("-", ":")


def run_command(command):
    """
    Run a command and return stripped stdout.

    Return an empty string if the command fails.
    """

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )

        if result.returncode == 0:
            return result.stdout.strip()

    except (subprocess.SubprocessError, OSError):
        pass

    return ""


def get_interface_ipv4(interface):
    """Return the first IPv4 address configured on the interface."""

    output = run_command(
        [
            "/usr/sbin/ip",
            "-4",
            "-o",
            "addr",
            "show",
            "dev",
            interface
        ]
    )

    for line in output.splitlines():
        fields = line.split()

        if "inet" not in fields:
            continue

        try:
            inet_index = fields.index("inet")
            ip_address = fields[inet_index + 1].split("/")[0]

            if is_valid_ipv4(ip_address):
                return ip_address

        except (ValueError, IndexError):
            continue

    return ""


def get_interface_gateway(interface):
    """
    Return the default gateway associated with the interface.

    An empty value is expected if wlan0 uses dhcpcd 'nogateway'.
    """

    output = run_command(
        [
            "/usr/sbin/ip",
            "-4",
            "route",
            "show",
            "default",
            "dev",
            interface
        ]
    )

    for line in output.splitlines():
        fields = line.split()

        if "via" not in fields:
            continue

        try:
            gateway = fields[fields.index("via") + 1]

            if is_valid_ipv4(gateway):
                return gateway

        except (ValueError, IndexError):
            continue

    return ""


def get_wifi_information(interface):
    """
    Return BSSID, ESSID, frequency and signal.

    For Ethernet or another non-wireless interface, return '-'
    for all four fields.
    """

    wireless_path = f"/sys/class/net/{interface}/wireless"

    if not os.path.isdir(wireless_path):
        return "-", "-", "-", "-"

    bssid = run_command(
        [
            "/sbin/iwgetid",
            interface,
            "-a",
            "-r"
        ]
    )

    essid = run_command(
        [
            "/sbin/iwgetid",
            interface,
            "-r"
        ]
    )

    iwconfig_output = run_command(
        [
            "/sbin/iwconfig",
            interface
        ]
    )

    signal = "-"
    frequency = "-"

    signal_match = re.search(
        r"Signal level[=:](-?\d+)\s*dBm",
        iwconfig_output
    )

    if signal_match:
        signal = signal_match.group(1)

    frequency_match = re.search(
        r"Frequency[:=]([0-9.]+)\s*GHz",
        iwconfig_output
    )

    if frequency_match:
        frequency = frequency_match.group(1)

    if not bssid:
        bssid = "-"

    if not essid:
        essid = "-"

    return bssid, essid, frequency, signal


def ping_host(host, interface, ip_version=None):
    """
    Ping a host once through the selected interface.

    Return True when the ping succeeds.
    """

    command = [
        "/usr/bin/ping"
    ]

    if ip_version == 4:
        command.append("-4")

    elif ip_version == 6:
        command.append("-6")

    command.extend(
        [
            "-I", interface,
            "-c", "1",
            "-W", str(PING_TIMEOUT),
            host
        ]
    )

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=PING_TIMEOUT + 3,
            check=False
        )

        return result.returncode == 0

    except (subprocess.SubprocessError, OSError):
        return False


def get_latency(host, interface):
    """
    Ping an IPv4 host and return latency in milliseconds.

    Return '-' if the ping fails or latency cannot be extracted.
    """

    command = [
        "/usr/bin/ping",
        "-4",
        "-I", interface,
        "-c", "1",
        "-W", str(PING_TIMEOUT),
        host
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=PING_TIMEOUT + 3,
            check=False
        )

        if result.returncode != 0:
            return "-"

        latency_match = re.search(
            r"time[=<]([0-9.]+)\s*ms",
            result.stdout
        )

        if latency_match:
            return latency_match.group(1)

    except (subprocess.SubprocessError, OSError):
        pass

    return "-"


def scan_subnet(subnet, interface):
    """Run nmap to populate the neighbour table."""

    command = [
        "/usr/bin/nmap",
        "-sn",
        "-n",
        "-e", interface,
        f"{subnet}.1-253"
    ]

    try:
        subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False
        )

    except (subprocess.SubprocessError, OSError) as error:
        print(f"Network scan error: {error}")


def get_neighbour_table(interface):
    """
    Return a dictionary mapping MAC addresses to IPv4 addresses
    from the selected interface's neighbour table.
    """

    neighbours = {}

    output = run_command(
        [
            "/usr/sbin/ip",
            "neigh",
            "show",
            "dev",
            interface
        ]
    )

    for line in output.splitlines():
        fields = line.split()

        if not fields or "lladdr" not in fields:
            continue

        try:
            ip_address = fields[0]
            mac_address = fields[fields.index("lladdr") + 1]

        except (ValueError, IndexError):
            continue

        if not is_valid_ipv4(ip_address):
            continue

        neighbours[normalise_mac(mac_address)] = ip_address

    return neighbours


def get_extender_ip(mac_address, neighbours):
    """Return the IP associated with an extender MAC address."""

    return neighbours.get(
        normalise_mac(mac_address),
        ""
    )


def get_loss_value(history):
    """
    Return rounded packet-loss percentage for a history deque.

    Return '-' if no valid tests have been recorded.
    """

    samples = len(history)

    if samples == 0:
        return "-"

    successful = sum(history)
    loss_percentage = ((samples - successful) / samples) * 100

    return f"{loss_percentage:.0f}"


###########################################################
# Process command-line arguments
###########################################################

parser = argparse.ArgumentParser(
    description="Monitor mesh availability through a network interface"
)

parser.add_argument(
    "interface",
    help="Monitoring interface, for example wlan0 or eth0"
)

args = parser.parse_args()

MONITOR_INTERFACE = args.interface


###########################################################
# Validate the selected interface
###########################################################

interface_path = f"/sys/class/net/{MONITOR_INTERFACE}"

if not os.path.exists(interface_path):
    parser.error(
        f"Interface '{MONITOR_INTERFACE}' does not exist"
    )

print(f"Monitoring interface: {MONITOR_INTERFACE}")


###########################################################
# Read extender MAC addresses
###########################################################

absolute_path = os.path.dirname(
    os.path.abspath(__file__)
)

devices_file = os.path.join(
    absolute_path,
    "mesh_devices.txt"
)

extenders = []

with open(devices_file, "r") as file:
    for line in file:
        mac_address = line.strip()

        if not mac_address:
            continue

        extenders.append(mac_address)


if not extenders:
    print(
        f"Warning: no extender MAC addresses were found "
        f"in {devices_file}"
    )


###########################################################
# Create rolling histories
###########################################################

extender_history = {
    mac_address: deque(maxlen=LOSS_WINDOW)
    for mac_address in extenders
}


###########################################################
# Create the CSV filename
###########################################################

hostname = run_command(
    [
        "/bin/hostname"
    ]
)

if not hostname:
    hostname = "unknown"

date_time = datetime.now().strftime(
    "%Y%m%d%H%M%S"
)

result_filename = (
    f"monitor_mesh_{hostname}_"
    f"{MONITOR_INTERFACE}_{date_time}.csv"
)

result_file = os.path.join(
    absolute_path,
    result_filename
)

print(f"Creating result file {result_file}")


###########################################################
# Create symlink to the current CSV
###########################################################

symlink_filename = (
    f"monitor_mesh_{hostname}_"
    f"{MONITOR_INTERFACE}.csv"
)

sym_link = os.path.join(
    absolute_path,
    symlink_filename
)

if os.path.lexists(sym_link):
    os.unlink(sym_link)

os.symlink(result_file, sym_link)

print(
    f"Creating symlink {sym_link} "
    f"to {result_file}"
)


###########################################################
# Create CSV headers
###########################################################

headers = [
    "Date",
    "BSSID",
    "ESSID",
    "Freq",
    "Signal",
    "Interface",
    "Link",
    "Latency",
    "GW_IP",
    "Google_IP",
    "Google_FQDN_v4",
    "Google_FQDN_v6"
]

for mac_address in extenders:
    extender_name = (
        "Ext_"
        + mac_address[-5:].replace(":", "")
    )

    headers.append(extender_name)
    headers.append(
        extender_name + "_LossPct"
    )


with open(
    result_file,
    "w",
    newline=""
) as csv_file:

    csv_writer = csv.writer(csv_file)
    csv_writer.writerow(headers)


###########################################################
# Monitoring loop
###########################################################

while True:

    print()
    print(
        f"Checking interface "
        f"{MONITOR_INTERFACE}..."
    )


    #######################################################
    # Check selected interface
    #######################################################

    my_ip = get_interface_ipv4(
        MONITOR_INTERFACE
    )

    if is_valid_ipv4(my_ip):

        octets = my_ip.split(".")

        my_subnet = ".".join(
            octets[:3]
        )

        link_available = True
        link_status = "up"

        print(
            f"{MONITOR_INTERFACE} IP is "
            f"{my_ip}"
        )

        print(
            f"My subnet is {my_subnet}"
        )

    else:

        my_subnet = ""
        link_available = False
        link_status = "down"

        print(
            f"WARNING: {MONITOR_INTERFACE} "
            f"has no IPv4 address"
        )


    #######################################################
    # Populate neighbour table
    #######################################################

    if link_available:

        print(
            f"Scanning {my_subnet}.1-253 "
            f"through {MONITOR_INTERFACE}..."
        )

        scan_subnet(
            my_subnet,
            MONITOR_INTERFACE
        )

        neighbours = get_neighbour_table(
            MONITOR_INTERFACE
        )

    else:

        print(
            "Skipping network scan because "
            "the interface is unavailable"
        )

        neighbours = {}


    #######################################################
    # Get wireless information
    #######################################################

    bssid, essid, frequency, signal = (
        get_wifi_information(
            MONITOR_INTERFACE
        )
    )


    #######################################################
    # Gateway test
    #######################################################

    gateway = get_interface_gateway(
        MONITOR_INTERFACE
    )

    # wlan0 may deliberately have no default route because
    # dhcpcd.conf contains "nogateway". In that case test
    # the expected .254 gateway on the local subnet.
    if not gateway and my_subnet:
        gateway = my_subnet + ".254"

    if (
        link_available
        and is_valid_ipv4(gateway)
    ):

        gateway_status = (
            "up"
            if ping_host(
                gateway,
                MONITOR_INTERFACE,
                ip_version=4
            )
            else "down"
        )

    else:

        gateway_status = "down"


    #######################################################
    # Internet tests
    #######################################################

    if link_available:

        google_ip_status = (
            "up"
            if ping_host(
                "8.8.8.8",
                MONITOR_INTERFACE,
                ip_version=4
            )
            else "down"
        )

        google_fqdn_v4_status = (
            "up"
            if ping_host(
                "google.ie",
                MONITOR_INTERFACE,
                ip_version=4
            )
            else "down"
        )

        google_fqdn_v6_status = (
            "up"
            if ping_host(
                "google.ie",
                MONITOR_INTERFACE,
                ip_version=6
            )
            else "down"
        )

        latency = get_latency(
            "www.google.com",
            MONITOR_INTERFACE
        )

    else:

        google_ip_status = "down"
        google_fqdn_v4_status = "down"
        google_fqdn_v6_status = "down"
        latency = "-"


    #######################################################
    # Create base CSV row
    #######################################################

    date_string = datetime.now().strftime(
        "%d/%m/%Y %H:%M:%S"
    )

    results = [
        date_string,
        bssid,
        essid,
        frequency,
        signal,
        MONITOR_INTERFACE,
        link_status,
        latency,
        gateway_status,
        google_ip_status,
        google_fqdn_v4_status,
        google_fqdn_v6_status
    ]


    #######################################################
    # Test each extender
    #######################################################

    for mac_address in extenders:

        state = "-"
        ip_address = ""

        if link_available:

            ip_address = get_extender_ip(
                mac_address,
                neighbours
            )

            if ip_address:

                print(
                    f"IP address of "
                    f"{mac_address} is "
                    f"{ip_address}"
                )

                ping_successful = ping_host(
                    ip_address,
                    MONITOR_INTERFACE,
                    ip_version=4
                )

                if ping_successful:
                    state = "up"
                    extender_history[
                        mac_address
                    ].append(1)

                else:
                    state = "down"
                    extender_history[
                        mac_address
                    ].append(0)

            else:

                print(
                    f"IP address of "
                    f"{mac_address} "
                    f"not found"
                )

                state = "down"

                # The interface is working, but the extender
                # wasn't found in the neighbour table.
                # Count this as extender unavailability.
                extender_history[
                    mac_address
                ].append(0)

        else:

            # The selected Pi interface is unavailable.
            # Extender status is unknown, so don't add a
            # failure to the extender's rolling history.

            state = "-"

            print(
                f"{mac_address}: not tested "
                f"because {MONITOR_INTERFACE} "
                f"is unavailable"
            )


        loss_value = get_loss_value(
            extender_history[mac_address]
        )

        if link_available:

            print(
                f"{mac_address}: "
                f"{state} "
                f"({loss_value}% loss)"
            )

        results.append(state)
        results.append(loss_value)


    #######################################################
    # Write CSV row
    #######################################################

    with open(
        result_file,
        "a",
        newline=""
    ) as csv_file:

        csv_writer = csv.writer(csv_file)
        csv_writer.writerow(results)
