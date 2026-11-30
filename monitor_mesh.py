import os
import subprocess
import re
from datetime import datetime
from collections import deque


### Function to check validity of IP address ###
def is_valid_ipv4(ip):
    ipv4_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'

    if re.match(ipv4_pattern, ip):
        octets = ip.split('.')

        for octet in octets:
            if not (0 <= int(octet) <= 255):
                return False

        return True

    return False


### Get Extender MAC addresses from file ###

absolute_path = os.path.dirname(os.path.abspath(__file__))
devices_file = absolute_path + "/mesh_devices.txt"

extenders = []

with open(devices_file, 'r') as file:
    for line in file:
        line = line.strip()

        if line:
            extenders.append(line)


### Rolling availability history for each extender ###
# Only valid tests are included in the loss calculation.
# If the Pi itself loses Wi-Fi, those samples are NOT
# counted as extender packet loss.

LOSS_WINDOW = 50

extender_history = {
    mac: deque(maxlen=LOSS_WINDOW)
    for mac in extenders
}


### Get current date/time ###

now = datetime.now()
date_time = now.strftime("%Y%m%d%H%M%S")


### Define file to save results ###

hostname = subprocess.check_output(
    "hostname",
    shell=True,
    text=True
).strip()

result_file = (
    absolute_path
    + "/monitor_mesh_"
    + hostname
    + "_"
    + date_time
    + ".csv"
)

print(f"Creating result file {result_file}")


### Create symlink to current results file ###

sym_link = (
    absolute_path
    + "/monitor_mesh_"
    + hostname
    + ".csv"
)

if os.path.lexists(sym_link):
    os.unlink(sym_link)

os.symlink(result_file, sym_link)

print(f"Creating sym link {sym_link} to {result_file}")


### Create headers ###

headers = (
    "Date,"
    "BSSID,"
    "ESSID,"
    "Freq,"
    "Signal,"
    "WiFi,"
    "Latency,"
    "GW_IP,"
    "Google_IP,"
    "Google_FQDN_v4,"
    "Google_FQDN_v6"
)

for mac_address in extenders:

    ext_name = "Ext_" + mac_address[-5:]
    ext_name = ext_name.replace(":", "")

    headers = (
        headers
        + ","
        + ext_name
        + ","
        + ext_name
        + "_LossPct"
    )


### Create result file ###

with open(result_file, 'w') as f:
    f.write(headers)
    f.write("\n")


### Loop continuously ###

while True:

    #####################################################
    # Check whether wlan0 has an IPv4 address
    #####################################################

    try:

        my_ip_cmd = (
            "ip -4 addr show wlan0 | "
            "awk '/inet / {print $2}' | "
            "cut -d/ -f1"
        )

        my_ip = subprocess.check_output(
            my_ip_cmd,
            shell=True,
            text=True
        ).strip()

    except:
        my_ip = ""


    if is_valid_ipv4(my_ip):

        my_octets = my_ip.split('.')

        my_subnet = (
            my_octets[0]
            + "."
            + my_octets[1]
            + "."
            + my_octets[2]
        )

        wifi_connected = True
        wifi_status = "up"

        print(f"My IP is {my_ip}")
        print(f"My subnet is {my_subnet}")

    else:

        wifi_connected = False
        wifi_status = "down"
        my_subnet = ""

        print(
            "WARNING: wlan0 has no IPv4 address "
            "- WiFi appears DOWN"
        )


    #####################################################
    # Populate ARP table
    #####################################################

    if wifi_connected:

        nmap_cmd = (
            "/usr/bin/nmap -sP -n "
            + my_subnet
            + ".1-253"
        )

        subprocess.run(
            nmap_cmd,
            shell=True,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

    else:

        print(
            "Skipping network scan "
            "- WiFi is DOWN"
        )


    #####################################################
    # Get Wi-Fi information
    #####################################################

    bssid_cmd = (
        "/sbin/iwgetid -a | "
        "/usr/bin/awk -F ': ' '{printf $2}'"
    )

    essid_cmd = (
        "/sbin/iwgetid | "
        "/usr/bin/awk -F ':' '{printf $2}'"
    )

    signal_cmd = (
        "/sbin/iwconfig wlan0 | "
        "grep 'Signal level' | "
        "/usr/bin/awk -F '=-' '{print $2}' | "
        "/usr/bin/awk -F ' dBm' '{print $1}'"
    )

    freq_cmd = (
        "/sbin/iwconfig wlan0 | "
        "grep 'Frequency' | "
        "/usr/bin/awk -F ' ' '{print $2}' | "
        "/usr/bin/awk -F ':' '{print $2}'"
    )


    print("Getting wifi info...")


    try:
        bssid = subprocess.check_output(
            bssid_cmd,
            shell=True,
            text=True
        ).strip()

        if not bssid:
            bssid = "-"

    except:
        bssid = "-"


    try:
        essid = subprocess.check_output(
            essid_cmd,
            shell=True,
            text=True
        ).strip()

        if not essid:
            essid = "-"

    except:
        essid = "-"


    try:
        signal = subprocess.check_output(
            signal_cmd,
            shell=True,
            text=True
        ).strip()

        if not signal:
            signal = "-"

    except:
        signal = "-"


    try:
        freq = subprocess.check_output(
            freq_cmd,
            shell=True,
            text=True
        ).strip()

        if not freq:
            freq = "-"

    except:
        freq = "-"


    #####################################################
    # Ping Gateway and Internet
    #####################################################

    if wifi_connected:

        state_gw_ip_cmd = (
            "ping -c 1 -W 2 "
            + my_subnet
            + ".254 > /dev/null 2>&1"
        )

        try:

            ping_result = subprocess.run(
                state_gw_ip_cmd,
                shell=True
            )

            if ping_result.returncode == 0:
                state_gw_ip = "up"
            else:
                state_gw_ip = "down"

        except:
            state_gw_ip = "down"

    else:

        state_gw_ip = "down"


    #####################################################
    # Google IPv4 address
    #####################################################

    try:

        ping_result = subprocess.run(
            [
                "/bin/ping",
                "-c", "1",
                "-W", "2",
                "8.8.8.8"
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False
        )

        if ping_result.returncode == 0:
            state_google_ip = "up"
        else:
            state_google_ip = "down"

    except:
        state_google_ip = "down"


    #####################################################
    # Google FQDN IPv4
    #####################################################

    try:

        ping_result = subprocess.run(
            [
                "/bin/ping",
                "-4",
                "-c", "1",
                "-W", "2",
                "google.ie"
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False
        )

        if ping_result.returncode == 0:
            state_google_fqdn_v4 = "up"
        else:
            state_google_fqdn_v4 = "down"

    except:
        state_google_fqdn_v4 = "down"


    #####################################################
    # Google FQDN IPv6
    #####################################################

    try:

        ping_result = subprocess.run(
            [
                "/bin/ping",
                "-6",
                "-c", "1",
                "-W", "2",
                "google.ie"
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False
        )

        if ping_result.returncode == 0:
            state_google_fqdn_v6 = "up"
        else:
            state_google_fqdn_v6 = "down"

    except:
        state_google_fqdn_v6 = "down"


    #####################################################
    # Google latency
    #####################################################

    latency_cmd = (
        "ping -4 -c 1 -W 2 www.google.com | "
        "grep -oP '.*time=\\K[0-9.]+'"
    )

    try:

        latency = subprocess.check_output(
            latency_cmd,
            shell=True,
            text=True
        ).strip()

        if not latency:
            latency = "-"

    except:

        latency = "-"


    #####################################################
    # Get time
    #####################################################

    now = datetime.now()

    dt_string = now.strftime(
        "%d/%m/%Y %H:%M:%S"
    )


    #####################################################
    # Create row of results
    #####################################################

    # Signal already comes back as a positive number from
    # the awk command, so prefix it with a minus sign.
    if signal != "-":
        signal_value = "-" + signal
    else:
        signal_value = "-"


    results = (
        dt_string
        + ","
        + bssid
        + ","
        + essid
        + ","
        + freq
        + ","
        + signal_value
        + ","
        + wifi_status
        + ","
        + latency
        + ","
        + state_gw_ip
        + ","
        + state_google_ip
        + ","
        + state_google_fqdn_v4
        + ","
        + state_google_fqdn_v6
    )


    #####################################################
    # Loop across extenders
    #####################################################

    for mac_address in extenders:

        # Always initialise values for this extender.

        ip_address = ""
        state = "down"


        #################################################
        # Only test extenders if Pi Wi-Fi is available
        #################################################

        if wifi_connected:

            ### Get IP address from ARP table ###

            cmd = (
                "/usr/sbin/arp -n | "
                "grep -i '"
                + mac_address
                + "' | "
                "/usr/bin/awk '{printf $1}'"
            )

            try:

                ip_address = subprocess.check_output(
                    cmd,
                    shell=True,
                    text=True
                ).strip()

            except subprocess.CalledProcessError:

                ip_address = ""


            if ip_address:

                print(
                    f"IP address of "
                    f"{mac_address} is "
                    f"{ip_address}"
                )

            else:

                print(
                    f"IP address of "
                    f"{mac_address} "
                    f"not found"
                )


            #################################################
            # Ping extender
            #################################################

            if is_valid_ipv4(ip_address):

                try:

                    ping_result = subprocess.run(
                        [
                            "/bin/ping",
                            "-c", "1",
                            "-W", "2",
                            ip_address
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        check=False
                    )

                    if ping_result.returncode == 0:
                        state = "up"
                    else:
                        state = "down"

                except (
                    subprocess.SubprocessError,
                    OSError
                ) as error:

                    print(
                        f"Ping error for "
                        f"{ip_address}: "
                        f"{error}"
                    )

                    state = "down"

            else:

                print(
                    f"No valid IP address "
                    f"for {mac_address}"
                )

                state = "down"


            #################################################
            # Update rolling loss
            #################################################

            if state == "up":
                extender_history[mac_address].append(1)
            else:
                extender_history[mac_address].append(0)


        else:

            #################################################
            # Pi Wi-Fi itself is down.
            #
            # Extender availability is unknown, so DON'T
            # count this as extender packet loss.
            #################################################

            state = "-"

            print(
                f"{mac_address}: not tested "
                f"- Pi WiFi is DOWN"
            )


        #################################################
        # Calculate rolling loss
        #################################################

        samples = len(
            extender_history[mac_address]
        )

        if samples > 0:

            successful = sum(
                extender_history[mac_address]
            )

            loss_pct = (
                (samples - successful)
                / samples
            ) * 100

            loss_value = f"{loss_pct:.0f}"

        else:

            loss_value = "-"


        if wifi_connected:

            print(
                f"{mac_address}: "
                f"{state} "
                f"({loss_value}% loss)"
            )


        #################################################
        # Add extender result to CSV
        #################################################

        results = (
            results
            + ","
            + state
            + ","
            + loss_value
        )


    #####################################################
    # Write complete row to CSV
    #####################################################

    with open(result_file, 'a') as f:

        f.write(results)
        f.write("\n")
