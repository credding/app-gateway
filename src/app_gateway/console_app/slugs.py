import secrets

ADJECTIVES = (
    "able", "agile", "amber", "ample", "azure", "bold", "brave", "breezy",
    "bright", "brisk", "calm", "candid", "cheery", "civic", "clever", "cosmic",
    "cozy", "crisp", "curious", "dapper", "daring", "dashing", "deft", "eager",
    "early", "earnest", "easy", "elated", "epic", "fair", "fancy", "fast",
    "fearless", "festive", "fine", "fluent", "fond", "frank", "fresh", "friendly",
    "frosty", "gentle", "giddy", "glad", "golden", "grand", "great", "happy",
    "hardy", "hearty", "helpful", "honest", "humble", "jolly", "jovial", "keen",
    "kind", "lively", "loyal", "lucid", "lucky", "mellow", "merry", "mighty",
    "modest", "neat", "nimble", "noble", "patient", "peppy", "plucky", "polite",
    "proud", "quick", "quiet", "rapid", "ready", "regal", "robust", "rosy",
    "rustic", "serene", "sharp", "shiny", "silver", "sleek", "smart", "snappy",
    "snug", "solid", "spry", "steady", "sturdy", "sunny", "swift", "tidy",
    "trusty", "upbeat", "vivid", "witty",
)  # fmt: skip

NOUNS = (
    "acorn", "badger", "beacon", "beaver", "birch", "bison", "breeze", "brook",
    "canyon", "cedar", "comet", "coral", "cougar", "coyote", "crane", "creek",
    "cricket", "dolphin", "dove", "eagle", "ember", "falcon", "fern", "finch",
    "fjord", "forest", "fox", "gazelle", "geyser", "glacier", "grove", "harbor",
    "hawk", "heron", "hill", "ibis", "island", "jaguar", "kestrel", "koala",
    "lagoon", "lake", "lark", "lemur", "lily", "lynx", "maple", "marmot",
    "meadow", "mesa", "moose", "moss", "newt", "oak", "ocean", "orca",
    "osprey", "otter", "owl", "panda", "pebble", "pelican", "pine", "plover",
    "pond", "prairie", "puffin", "quail", "rabbit", "raven", "reef", "ridge",
    "river", "robin", "salmon", "sparrow", "spruce", "squirrel", "star", "stone",
    "summit", "swan", "thistle", "thrush", "tiger", "trout", "tulip", "tundra",
    "valley", "walrus", "willow", "wombat", "wren", "yak", "zebra", "aspen",
    "basin", "bluff", "cove", "delta",
)  # fmt: skip


def generate_slug(digits: int = 0) -> str:
    adjective = secrets.choice(ADJECTIVES)
    noun = secrets.choice(NOUNS)
    if digits == 0:
        return f"{adjective}-{noun}"
    lower = 10 ** (digits - 1)
    number = lower + secrets.randbelow(9 * lower)
    return f"{adjective}-{noun}-{number}"
