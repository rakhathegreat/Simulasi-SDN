from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch, Node
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info
from mininet.term import makeTerm


class LinuxRouter(Node):
    """Router Linux untuk routing antar subnet."""

    def config(self, **params):
        super().config(**params)
        self.cmd('sysctl -w net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl -w net.ipv4.ip_forward=0')
        super().terminate()


def purdue_topology():
    net = Mininet(controller=RemoteController, switch=OVSKernelSwitch, link=TCLink)

    info('*** Menambahkan controller\n')
    c0 = net.addController(
        'c0',
        controller=RemoteController,
        ip='127.0.0.1',
        port=6653
    )

    info('*** Menambahkan switch per level Purdue\n')
    s1 = net.addSwitch('s1')  # Field Level
    s2 = net.addSwitch('s2')  # Control Level
    s3 = net.addSwitch('s3')  # Operations Level
    s4 = net.addSwitch('s4')  # Enterprise Zone

    info('*** Menambahkan router antar level\n')
    r0 = net.addHost('r0', cls=LinuxRouter, ip='0.0.0.0')

    # =========================
    # FIELD LEVEL - 10.0.1.0/24
    # =========================
    info('*** Menambahkan host Field Level\n')
    h1 = net.addHost('h1', ip='10.0.1.1/24', defaultRoute='via 10.0.1.254')  # Temperature Sensor
    h4 = net.addHost('h4', ip='10.0.1.4/24', defaultRoute='via 10.0.1.254')  # Robot/Actuator
    h5 = net.addHost('h5', ip='10.0.1.5/24', defaultRoute='via 10.0.1.254')  # Conveyor Controller
    h6 = net.addHost('h6', ip='10.0.1.6/24', defaultRoute='via 10.0.1.254')  # Industrial Camera

    # ==========================
    # CONTROL LEVEL - 10.0.2.0/24
    # ==========================
    info('*** Menambahkan host Control Level\n')
    h2 = net.addHost('h2', ip='10.0.2.2/24', defaultRoute='via 10.0.2.254')  # PLC
    h3 = net.addHost('h3', ip='10.0.2.3/24', defaultRoute='via 10.0.2.254')  # HMI

    # =============================
    # OPERATIONS LEVEL - 10.0.3.0/24
    # =============================
    info('*** Menambahkan host Operations Level\n')
    h7 = net.addHost('h7', ip='10.0.3.7/24', defaultRoute='via 10.0.3.254')  # SCADA Server
    h8 = net.addHost('h8', ip='10.0.3.8/24', defaultRoute='via 10.0.3.254')  # Historian Server
    h9 = net.addHost('h9', ip='10.0.3.9/24', defaultRoute='via 10.0.3.254')  # Engineering Workstation

    # ============================
    # ENTERPRISE ZONE - 10.0.4.0/24
    # ============================
    info('*** Menambahkan host Enterprise Zone\n')
    h10 = net.addHost('h10', ip='10.0.4.10/24', defaultRoute='via 10.0.4.254')  # Admin PC
    h11 = net.addHost('h11', ip='10.0.4.11/24', defaultRoute='via 10.0.4.254')  # Supervisor PC
    h12 = net.addHost('h12', ip='10.0.4.12/24', defaultRoute='via 10.0.4.254')  # Attacker Host

    info('*** Menambahkan link router ke setiap level\n')
    net.addLink(r0, s1, intfName1='r0-eth0')
    net.addLink(r0, s2, intfName1='r0-eth1')
    net.addLink(r0, s3, intfName1='r0-eth2')
    net.addLink(r0, s4, intfName1='r0-eth3')

    info('*** Menambahkan link host ke switch masing-masing level\n')

    # Field
    net.addLink(h1, s1)
    net.addLink(h4, s1)
    net.addLink(h5, s1)
    net.addLink(h6, s1)

    # Control
    net.addLink(h2, s2)
    net.addLink(h3, s2)

    # Operations
    net.addLink(h7, s3)
    net.addLink(h8, s3)
    net.addLink(h9, s3)

    # Enterprise
    net.addLink(h10, s4)
    net.addLink(h11, s4)
    net.addLink(h12, s4)

    info('*** Menjalankan network\n')
    net.build()

    info('*** Mengatur IP interface router\n')
    r0.cmd('ifconfig r0-eth0 10.0.1.254/24 up')
    r0.cmd('ifconfig r0-eth1 10.0.2.254/24 up')
    r0.cmd('ifconfig r0-eth2 10.0.3.254/24 up')
    r0.cmd('ifconfig r0-eth3 10.0.4.254/24 up')
    r0.cmd('sysctl -w net.ipv4.ip_forward=1')

    info('*** Menjalankan controller dan switch\n')
    c0.start()
    s1.start([c0])
    s2.start([c0])
    s3.start([c0])
    s4.start([c0])

    info('*** Menampilkan IP host\n')
    for host in net.hosts:
        info(f'{host.name} -> {host.IP()}\n')

    info('*** Routing table router\n')
    info(r0.cmd('route -n'))

    info('*** Network siap. Masuk ke CLI Mininet\n')
    CLI(net)

    info('*** Menghentikan network\n')
    net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    purdue_topology()
