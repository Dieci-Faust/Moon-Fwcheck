///|
// Each character specifies BOTH actions in (src, dst, sport, dport) order.
// . = both DROP, B = both ACCEPT, L/R = only that side accepts.
fn m13_hand() -> Array[(M13Case, String)] {
  let cases : Array[(M13Case, String)] = []
  fn add(
    name : String,
    domain : M13Domain,
    left : M13Policy,
    right : M13Policy,
    expected : String,
  ) -> Unit {
    cases.push(({ name, domain, left, right, }, expected))
  }

  let three : M13Domain = {
    src: (0xc0000201U, 32),
    dst: (0xc6336401U, 32),
    sport: (40001, 40001),
    dport: (100, 102),
  }
  let empty = m13_policy("*filter\n:INPUT DROP\nCOMMIT", [])
  let allow = m13_policy(m11_text("-A INPUT -p tcp --dport 101 -j ACCEPT"), [
    m11_rule(Permit, TcpOnly, (5, 1, 2), dports=[(101, 101)]),
  ])
  let block = m13_policy(m11_text("-A INPUT -p tcp --dport 101 -j DROP"), [
    m11_rule(Deny, TcpOnly, (5, 1, 2), dports=[(101, 101)]),
  ])
  add("interior", three, empty, allow, ".R.")
  add("path-only", three, empty, block, "...")

  // Both sides accept one of 144 packets. Moving that one exception
  // changes two actions, even though neither side's permit count changes.
  let four : M13Domain = {
    src: (0xc0000200U, 30),
    dst: (0xc6336400U, 30),
    sport: (40000, 40002),
    dport: (100, 102),
  }
  fn exception(rule : String, dst : UInt32) -> M13Policy {
    m13_policy(m11_text(rule), [
      m11_rule(
        Permit,
        TcpOnly,
        (5, 1, 2),
        src=(0xc0000201U, 0xc0000201U),
        dst=(dst, dst),
        sports=[(40001, 40001)],
        dports=[(101, 101)],
      ),
    ])
  }
  let a = exception(
    "-A INPUT -s 192.0.2.1 -d 198.51.100.1 -p tcp --sport 40001 --dport 101 -j ACCEPT",
    0xc6336401U,
  )
  let b = exception(
    "-A INPUT -s 192.0.2.1 -d 198.51.100.2 -p tcp --sport 40001 --dport 101 -j ACCEPT",
    0xc6336402U,
  )
  add("same-host", four, a, a, ".".repeat(49) + "B" + ".".repeat(94))
  add("moved-host", four, a, b, ".".repeat(49) + "L........R" + ".".repeat(85))

  let holes =
    #|-A INPUT -j DROP
    #|-I INPUT -p tcp -m multiport --dports 0:65532,65534:65535 -j ACCEPT
    #|-I INPUT -p tcp -m multiport --sports 0:2,4:65535 -j ACCEPT
  add(
    "sparse",
    { ..three, sport: (1, 5), dport: (65531, 65535), },
    m13_policy("*filter\n:INPUT ACCEPT\nCOMMIT", [], fallback=Permit),
    m13_policy(m11_text(holes), [
      m11_rule(Permit, TcpOnly, (7, 1, 2), sports=[(0, 2), (4, 65535)]),
      m11_rule(Permit, TcpOnly, (6, 1, 2), dports=[(0, 65532), (65534, 65535)]),
      m11_rule(Deny, Wildcard, (5, 1, 2)),
    ]),
    "BBBBBBBBBBBBLBBBBBBBBBBBB",
  )
  let inserted =
    #|-A INPUT -p tcp --dport 100:103 -j ACCEPT
    #|-I INPUT 1 -p tcp --dport 101:102 -j DROP
  add(
    "first-match",
    { ..three, dport: (99, 103), },
    m13_policy(m11_text(inserted), [
      m11_rule(Deny, TcpOnly, (6, 1, 2), dports=[(101, 102)]),
      m11_rule(Permit, TcpOnly, (5, 1, 2), dports=[(100, 103)]),
    ]),
    allow,
    ".LR.L",
  )
  add(
    "crossed-subnets",
    { ..four, sport: (1, 1), dport: (443, 443), },
    m13_policy(m11_text("-A INPUT -s 192.0.2.2/31 -j ACCEPT"), [
      m11_rule(Permit, Wildcard, (5, 1, 2), src=(0xc0000202U, 0xc0000203U)),
    ]),
    m13_policy(m11_text("-A INPUT -d 198.51.100.0/31 -j ACCEPT"), [
      m11_rule(Permit, Wildcard, (5, 1, 2), dst=(0xc6336400U, 0xc6336401U)),
    ]),
    "RR..RR..BBLLBBLL",
  )
  add(
    "extrema",
    {
      src: (0U, 31),
      dst: (0xffffffffU, 31),
      sport: (0, 1),
      dport: (65534, 65535),
    },
    empty,
    m13_policy(
      m11_text(
        "-A INPUT -s 0.0.0.0/32 -d 255.255.255.255 -p tcp --sport 0 --dport 65535 -j ACCEPT",
      ),
      [
        m11_rule(
          Permit,
          TcpOnly,
          (5, 1, 2),
          src=(0U, 0U),
          dst=(0xffffffffU, 0xffffffffU),
          sports=[(0, 0)],
          dports=[(65535, 65535)],
        ),
      ],
    ),
    ".....R..........",
  )
  cases
}
