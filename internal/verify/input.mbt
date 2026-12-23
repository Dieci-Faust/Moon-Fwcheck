///|
/// Decode each item before inspecting subsequent requirements so an error
/// always identifies the first invalid item, in either mode.
fn[T] parse_items(
  text : String,
  limit : Int32,
  decode : (Map[String, Json], Expectation) -> T raise VerifyError,
) -> Array[T] raise VerifyError {
  let input = @json.parse(
    text,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ =>
      raise Invalid("expected a JSON requirement array without duplicate keys")
  }
  guard input is Array(items) && !items.is_empty() && items.length() <= limit else {
    raise Invalid("expected a JSON array of 1..\{limit} requirements")
  }
  let requirements = []
  for i, item in items {
    guard item is Object(fields) else {
      raise Invalid("requirements[\{i}]: expected an object")
    }
    let expected : Expectation = match fields.get("expect") {
      Some(String("ACCEPT")) => Exact(Accept)
      Some(String("DROP")) => Exact(Drop)
      Some(String("REJECT")) => Exact(Reject)
      Some(String("NO_ACCEPT")) => NoAccept
      _ =>
        raise Invalid(
          "requirements[\{i}]: expect must be ACCEPT, DROP, REJECT or NO_ACCEPT",
        )
    }
    // Only this parser owns the decoded object. The decoder may replace
    // range fields by their lower endpoints before validating the packet.
    fields.remove("expect")
    let requirement = decode(fields, expected) catch {
      Invalid(reason) => raise Invalid("requirements[\{i}]: \{reason}")
    }
    requirements.push(requirement)
  }
  requirements
}

///|
fn packet_query(
  fields : Map[String, Json],
  ipv6 : Bool,
) -> @compare.Query raise VerifyError {
  @compare.parse_query(Json::object(fields), ipv6) catch {
    @compare.Invalid(reason) => raise Invalid(reason)
  }
}

///|
pub fn parse_requirements(
  text : String,
  ipv6 : Bool,
  max_packets~ : Int32,
) -> Array[Requirement] raise VerifyError {
  parse_items(text, max_packets, (fields, expected) => {
    query: packet_query(fields, ipv6),
    expected,
  })
}
