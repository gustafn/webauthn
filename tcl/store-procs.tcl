# SPDX-License-Identifier: MPL-2.0

::xo::library doc {
    Storage object for temporary storing authentication data
}

nx::Class create ::xo::WebAuthnStore::Cache {
    #
    # Cache for "ceremony" state (challenge, origin, rpId, return_url)
    #
    set :cacheName webauth
    ns_cache_create ${:cacheName} 10000
    :public object method set {{-expires 5m} key dict} {
        # Cache temporary WebAuthn ceremony state. An existing unexpired
        # entry is reused.
        # @param expires Expiration interval for a new entry (default 5m).
        # @param key Cache key for the ceremony.
        # @param dict Ceremony state to store on a cache miss.
        # @return The stored or reused state dictionary.
        ns_cache_eval -expires $expires -- ${:cacheName} $key {set dict} 
    }
    :public object method get {key} {
        # Retrieve temporary WebAuthn ceremony state. A cache miss raises
        # an error.
        # @param key Cache key for the ceremony.
        # @return The cached state dictionary.
        ns_cache_get ${:cacheName} $key
    }
    :public object method unset {key} {
        # Remove temporary WebAuthn ceremony state from the cache.
        # @param key Cache key for the ceremony.
        ns_cache_flush ${:cacheName} $key
    }
    :public object method keys {} {
        # List the keys in the WebAuthn ceremony cache.
        # @return A Tcl list of cache keys.
        ns_cache_keys ${:cacheName}
    }
}
