///|
// The same TCP terminal precedes both the call and the child selectors.
// For UDP it costs a step at each visit but cannot hide the DNS exception.
let m16_goto_policy : String =
  #|*filter
  #|:INPUT DROP
  #|:X -
  #|-A INPUT -p tcp -j ACCEPT
  #|-A INPUT -i eth+ ! -s 192.0.2.0/31 -g X
  #|-A INPUT -p udp --dport 56 -j ACCEPT
  #|-A X -p tcp -j ACCEPT
  #|-A X -p udp ! --dport 51 -j RETURN
  #|-A X -j ACCEPT
  #|COMMIT

///|
let m16_jump_policy : String =
  #|*filter
  #|:INPUT DROP
  #|:X -
  #|-A INPUT -p 6 -j ACCEPT
  #|-A INPUT -i eth1 ! -s 192.0.2.0/31 -j X
  #|-A INPUT -p 17 --dport 55 -j ACCEPT
  #|-A X -p tcp -j ACCEPT
  #|-A X -p udp -m multiport ! --dports 51,53 -j RETURN
  #|-A X -p tcp --dport 56 -j ACCEPT
  #|-A X -j ACCEPT
  #|COMMIT

///|
// For ports 50..57, a rule ending at 0 always misses. Use the handwritten
// set of ports reaching the final ACCEPT on each side, without reading the AST.
fn m16_chain_paths(
  proto : @lib.Protocol,
  host : Int32,
  name : String,
) -> Array[(Bytes, Array[ChainPath])] {
  let tcp = if proto is Tcp { 57 } else { 0 }
  let prefix = if host == 3 && name != "lo" { 57 } else { 0 }
  let exact = if host == 3 && name == "eth1" { 57 } else { 0 }
  let left = Array::makei(8, i => {
    let port = i + 50
    let ret = if port == 51 { 0 } else { 57 }
    let rules : OracleChains = {
      "INPUT": (
        2,
        [(4, 0, tcp, Accept), (5, 0, prefix, Goto("X")), (6, 56, 56, Accept)],
      ),
      "X": (3, [(7, 0, tcp, Accept), (8, 0, ret, Return), (9, 0, 57, Accept)]),
    }
    chain_path(rules, port)
  })
  let right = Array::makei(8, i => {
    let port = i + 50
    let ret = if port == 51 || port == 53 { 0 } else { 57 }
    let rules : OracleChains = {
      "INPUT": (
        2,
        [(4, 0, tcp, Accept), (5, 0, exact, Jump("X")), (6, 55, 55, Accept)],
      ),
      "X": (
        3,
        [
          (7, 0, tcp, Accept),
          (8, 0, ret, Return),
          (9, 0, 0, Accept),
          (10, 0, 57, Accept),
        ],
      ),
    }
    chain_path(rules, port)
  })
  [
    (@utf8.encode(m16_goto_policy), left),
    (@utf8.encode(m16_jump_policy), right),
  ]
}

///|
test "M16.1 mixed protocol chains preserve the DNS cut, return paths and both budgets" {
  // Only the right child splits 53. Goto hides 56, but Jump can resume
  // at 55. If neither call is taken the only boundaries come from INPUT.
  for
    (proto, host, name, starts, total) in [
      (@lib.Protocol::Udp, 3, "eth1", [50, 51, 52, 53, 54, 55, 56, 58], 70),
      (Udp, 3, "eth0", [50, 51, 52, 55, 56, 58], 40),
      (Udp, 3, "lo", [50, 55, 56, 57, 58], 30),
      (Udp, 1, "eth1", [50, 55, 56, 57, 58], 30),
      (Tcp, 3, "eth1", [50, 58], 2),
    ] {
    let src = "192.0.2.\{host}"
    let samples = m16_chain_paths(proto, host, name)
    let costs = Array::makei(starts.length() - 1, i => {
      let j = starts[i] - 50
      samples[0].1[j].steps.length() + samples[1].1[j].steps.length()
    })
    assert_eq(costs.fold(init=0, (sum, n) => sum + n), total)
    let sweep = proto is Udp && host == 3 && name == "eth1"
    if sweep {
      // The fourth pair completes at 41 steps. A per-side limit of
      // five leaves 53 incomplete but can still prove a change at 55.
      assert_eq(costs, [10, 11, 10, 10, 10, 9, 10])
      assert_eq(samples[1].1[3].steps.length(), 6)
      assert_eq(samples[1].1[5].steps.length(), 5)
    }
    m15_check_paths(name, samples, starts, sweep~, src~, proto~, total~)
  }
}
