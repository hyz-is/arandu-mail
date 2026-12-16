// Package disposable says whether an e-mail address belongs to a disposable
// (temporary, throwaway) mailbox service, so a sign-up can refuse it.
//
// The list is embedded in the package: nothing is read from disk and nothing is
// fetched when it is used. It comes from the public
// disposable-email-domains/disposable-email-domains project (CC0 1.0), and
// Source tells which commit of it this release carries. A domain matches when
// it, or any parent domain, is on the list, so "x.mailinator.com" is caught by
// "mailinator.com".
//
//	if disposable.Address(email) {
//		return errors.New("use a permanent e-mail address")
//	}
//
// An application that needs its own extra domains, or an exception to the
// list, builds a Checker with New. A Checker is immutable and safe for
// concurrent use.
//
// The package answers one question: is this domain on a list of throwaway
// mailbox services. It does not check that an address is well formed, that the
// domain has an MX record or that the mailbox exists. A free mailbox with a
// stable address (Gmail, Outlook, the free aliases of a privacy mail provider)
// is not disposable and is not on the list; an application that wants to refuse
// one adds it as an extra domain.
//
// The package depends on the standard library and this module's own Punycode
// helper only.
package disposable
