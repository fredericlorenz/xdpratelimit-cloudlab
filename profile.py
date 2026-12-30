"""Allocate bare-metal nodes for the RSS-steered XDP eviction experiments.

The victim and attacker are connected through an isolated experiment link.
CloudLab supplies separate control-network interfaces for SSH and management.
An optional controller node drives both over the control network only.

Instructions:
After the experiment starts, the repository setup service builds both programs
and records the experiment interface and hardware diagnostics in
/local/cloudlab-node-diagnostics.txt. Do not send spoofed traffic through the
control interface. See cloudlab/README.md in the repository for the hardware
validation checklist.
"""

import geni.portal as portal
import geni.rspec.pg as pg


context = portal.Context()

HARDWARE_TYPES = [
    ("c6525-25g", "Utah c6525-25g: Mellanox ConnectX-5, 25 GbE"),
    ("c6620", "Utah c6620: Intel E810-XXV 25 GbE and E810-C 100 GbE"),
    ("d6515", "Utah d6515: Broadcom BCM57414, 25 GbE"),
    ("xl170", "Utah xl170: Mellanox ConnectX-4, 10/25 GbE"),
]

context.defineParameter(
    "victim_hardware_type",
    "Victim bare-metal node type",
    portal.ParameterType.STRING,
    "d6515",
    HARDWARE_TYPES,
    longDescription=(
        "Select the receiver node type. Trial configs verify the experiment "
        "interface's NIC model and negotiated link speed before setup."
    ),
)
context.defineParameter(
    "attacker_hardware_type",
    "Attacker bare-metal node type",
    portal.ParameterType.STRING,
    "c6525-25g",
    HARDWARE_TYPES,
    longDescription=(
        "Use c6525-25g as the sender for Intel or Broadcom receiver tests. "
        "For ConnectX-5 receive tests, select c6525-25g for both nodes."
    ),
)
context.defineParameter(
    "experiment_link_kbps",
    "Experiment link speed",
    portal.ParameterType.INTEGER,
    0,
    [(0, "Any port"), (25000000, "25 Gb/s"), (100000000, "100 Gb/s")],
    longDescription=(
        "A c6620 has a 25 Gb/s E810-XXV and a 100 Gb/s E810-C experiment port. "
        "Request 25 Gb/s for configs that expect the E810-XXV. Any port lets "
        "CloudLab choose, which gave the E810-C so far."
    ),
)
context.defineParameter(
    "controller_hardware_type",
    "Controller node type",
    portal.ParameterType.STRING,
    "none",
    [("none", "No controller node")] + HARDWARE_TYPES,
    longDescription=(
        "Add a node that runs the trial controller. It has no experiment "
        "interface, so it reaches the victim and attacker over the control "
        "network only and cannot add traffic to the experiment link."
    ),
)
context.defineParameter(
    "disk_image",
    "Disk-image URN",
    portal.ParameterType.IMAGE,
    "urn:publicid:IDN+emulab.net+image+emulab-ops//UBUNTU24-64-STD",
    longDescription=(
        "Use a current CloudLab stock Linux image. Change this value if the "
        "selected aggregate exposes the image under a different URN."
    ),
)

params = context.bindParameters()
request = context.makeRequestRSpec()

victim = request.RawPC("victim")
victim.hardware_type = params.victim_hardware_type
victim.disk_image = params.disk_image
victim_iface = victim.addInterface("experiment")
if params.victim_hardware_type == "d6515":
    victim_iface.component_id = "eth1"
if params.victim_hardware_type == "c6620":
    victim_iface.component_id = "eth1"
victim_iface.addAddress(pg.IPv4Address("10.77.0.1", "255.255.255.0"))
victim.addService(
    pg.Execute(
        shell="bash",
        command="sudo /bin/bash /local/repository/cloudlab/setup.sh",
    )
)

attacker = request.RawPC("attacker")
attacker.hardware_type = params.attacker_hardware_type
attacker.disk_image = params.disk_image
attacker_iface = attacker.addInterface("experiment")
if params.attacker_hardware_type == "c6620":
    attacker_iface.component_id = "eth1"
attacker_iface.addAddress(pg.IPv4Address("10.77.0.2", "255.255.255.0"))
attacker.addService(
    pg.Execute(
        shell="bash",
        command="sudo /bin/bash /local/repository/cloudlab/setup.sh",
    )
)

experiment_link = request.Link("experiment-link")
if params.experiment_link_kbps:
    experiment_link.bandwidth = params.experiment_link_kbps
experiment_link.addInterface(victim_iface)
experiment_link.addInterface(attacker_iface)

if params.controller_hardware_type != "none":
    controller = request.RawPC("controller")
    controller.hardware_type = params.controller_hardware_type
    controller.disk_image = params.disk_image
    controller.addService(
        pg.Execute(
            shell="bash",
            command="sudo /bin/bash /local/repository/cloudlab/setup.sh controller",
        )
    )

context.printRequestRSpec(request)
