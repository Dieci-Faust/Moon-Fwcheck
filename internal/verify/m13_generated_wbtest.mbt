///|
// Sample parameters once. Render the source and write integer predicates
// separately, without reading either back from a policy or a report.
fn m13_generated() -> Array[M13Case] {
  let mut seed = 0x4d313331U
  fn draw(n : UInt32) -> UInt32 {
    seed = seed ^ (seed << 13)
    seed = seed ^ (seed >> 17)
    seed = seed ^ (seed << 5)
    seed % n
  }

  fn action(a : M11Action) -> String {
    if a == Permit {
      "ACCEPT"
    } else {
      "DROP"
    }
  }

  fn policy(domain : M13Domain) -> M13Policy {
    let src = domain.src.0 + draw(4U)
    let dst = domain.dst.0 + draw(4U)
    let sport = domain.sport.0 + draw(3U).reinterpret_as_int()
    let dport = domain.dport.0 + draw(2U).reinterpret_as_int()
    let sparse_src = domain.sport.0 + draw(2U).reinterpret_as_int()
    let sparse_dst = domain.dport.0 + draw(2U).reinterpret_as_int()
    // Opposite actions on intersecting rules make first-match order observable.
    let first : M11Action = if draw(2U) == 0U { Permit } else { Deny }
    let second : M11Action = if first == Permit { Deny } else { Permit }
    let fallback : M11Action = if draw(2U) == 0U { Permit } else { Deny }
    let last : M11Action = if fallback == Permit { Deny } else { Permit }
    // Move both hosts into the other /31 so the last rule is reachable.
    let x = src ^ 2U
    let y = dst ^ 2U
    let s = m11_dotted(src & 0xfffffffeU)
    let d = m11_dotted(dst & 0xfffffffeU)
    let text =
      $|*filter
      $|:INPUT \{action(fallback)}
      $|-A INPUT -s \{s}/31 -d \{d}/31 -p tcp --sport \{sport}:\{sport + 1} -m multiport --dports \{sparse_dst},\{sparse_dst + 2} -j \{action(first)}
      $|-A INPUT -s \{s}/31 -p tcp --dport \{dport}:\{dport + 2} -j \{action(second)}
      $|-A INPUT -d \{d}/31 -p tcp -m multiport --sports \{sparse_src},\{sparse_src + 2} -j \{action(first)}
      $|-A INPUT -s \{m11_dotted(x)}/32 -d \{m11_dotted(y)}/32 -j \{action(last)}
      $|COMMIT
    m13_policy(
      text,
      [
        m11_rule(
          first,
          TcpOnly,
          (3, 1, 2),
          src=m11_block(src, 31),
          dst=m11_block(dst, 31),
          sports=[(sport, sport + 1)],
          dports=[(sparse_dst, sparse_dst), (sparse_dst + 2, sparse_dst + 2)],
        ),
        m11_rule(second, TcpOnly, (4, 1, 2), src=m11_block(src, 31), dports=[
          (dport, dport + 2),
        ]),
        m11_rule(first, TcpOnly, (5, 1, 2), dst=m11_block(dst, 31), sports=[
          (sparse_src, sparse_src),
          (sparse_src + 2, sparse_src + 2),
        ]),
        m11_rule(last, Wildcard, (6, 1, 2), src=(x, x), dst=(y, y)),
      ],
      fallback~,
    )
  }

  let cases = []
  for i in 0..<32 {
    let src = 0xc0000200U + 4U * draw(64U)
    let dst = 0xc6336400U + 4U * draw(64U)
    let sport = draw(65533U).reinterpret_as_int()
    let dport = draw(65533U).reinterpret_as_int()
    let domain : M13Domain = {
      src: (src, 30),
      dst: (dst, 30),
      sport: (sport, sport + 3),
      dport: (dport, dport + 3),
    }
    let left = policy(domain)
    let right = policy(domain)
    cases.push({ name: "seeded-\{i}", domain, left, right, })
  }
  cases
}
