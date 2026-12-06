import { __, sprintf } from '@wordpress/i18n';

export default function TwoFactorNotice( {
	profileUrl,
	settings,
	onChange,
	roles,
} ) {
	const href = profileUrl || 'profile.php#gswp-2fa';

	const isEnabled =
		settings.tfa_enabled === '1' || settings.tfa_enabled === true;

	const rememberEnabled =
		settings.tfa_remember === '1' || settings.tfa_remember === true;

	const envBindingEnabled =
		settings.tfa_env_binding === undefined
			? true
			: settings.tfa_env_binding === '1' ||
			  settings.tfa_env_binding === true;

	const bypassEnvEnabled =
		settings.tfa_bypass_nonprod_env === undefined
			? true
			: settings.tfa_bypass_nonprod_env === '1' ||
			  settings.tfa_bypass_nonprod_env === true;

	const bypassHosts =
		settings.tfa_bypass_hosts === undefined
			? ''
			: settings.tfa_bypass_hosts;

	const bypassActive =
		settings.tfa_bypass_active === '1' ||
		settings.tfa_bypass_active === true;

	const confirmOwnHost =
		settings.tfa_bypass_confirm_own_host === '1' ||
		settings.tfa_bypass_confirm_own_host === true;

	const siteOrigin =
		settings.tfa_site_origin === undefined ? '' : settings.tfa_site_origin;

	const graceDays =
		settings.tfa_grace_days === undefined ? '14' : settings.tfa_grace_days;

	const blockAppPasswords =
		settings.tfa_block_app_passwords === '1' ||
		settings.tfa_block_app_passwords === true;

	const exemptUsers =
		settings.tfa_app_password_exempt_users === undefined
			? ''
			: settings.tfa_app_password_exempt_users;

	const enforcedRoles = Array.isArray( settings.tfa_enforced_roles )
		? settings.tfa_enforced_roles
		: [];

	const roleList = roles && typeof roles === 'object' ? roles : {};

	const toggleRole = ( slug ) => {
		const next = enforcedRoles.includes( slug )
			? enforcedRoles.filter( ( r ) => r !== slug )
			: [ ...enforcedRoles, slug ];
		onChange( 'tfa_enforced_roles', next );
	};

	return (
		<div className="bg-white shadow-sm ring-1 ring-gray-900/5 rounded-xl">
			<div className="px-4 py-6 sm:p-8">
				<h2 className="text-base font-semibold leading-7 text-gray-900">
					{ __(
						'Two-Factor Authentication',
						'google-security-for-wordpress'
					) }
				</h2>
				<p className="mt-1 text-sm leading-6 text-gray-600">
					{ __(
						'Time-based one-time passwords (TOTP) compatible with Google Authenticator, Authy, 1Password, and Microsoft Authenticator. Each user enables it from their own profile screen.',
						'google-security-for-wordpress'
					) }
				</p>

				{ /* Master switch */ }
				<div className="mt-6 flex items-start justify-between gap-x-6 border-t border-gray-100 pt-6">
					<div className="flex-1">
						<h3 className="text-sm font-semibold text-gray-900">
							{ __(
								'Enable feature',
								'google-security-for-wordpress'
							) }
						</h3>
						<p className="mt-1 text-sm text-gray-500">
							{ __(
								'When disabled, the login challenge is skipped for everyone (no one is locked out) and the profile enrolment UI is hidden.',
								'google-security-for-wordpress'
							) }
						</p>
					</div>
					<div className="flex items-center gap-x-3 pt-0.5">
						<span className="text-sm text-gray-600">
							{ isEnabled
								? __(
										'Enabled',
										'google-security-for-wordpress'
								  )
								: __(
										'Disabled',
										'google-security-for-wordpress'
								  ) }
						</span>
						<button
							type="button"
							aria-pressed={ isEnabled }
							className={ `relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-indigo-600 focus:ring-offset-2 ${
								isEnabled ? 'bg-indigo-600' : 'bg-gray-200'
							}` }
							onClick={ () =>
								onChange( 'tfa_enabled', isEnabled ? '0' : '1' )
							}
						>
							<span
								aria-hidden="true"
								className={ `pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
									isEnabled
										? 'translate-x-5'
										: 'translate-x-0'
								}` }
							/>
						</button>
					</div>
				</div>

				{ /* Per-role enforcement */ }
				{ isEnabled && (
					<div className="mt-6 border-t border-gray-100 pt-6 animate-fadeIn">
						<h3 className="text-sm font-semibold text-gray-900">
							{ __(
								'Require for roles',
								'google-security-for-wordpress'
							) }
						</h3>
						<p className="mt-1 text-sm text-gray-500">
							{ __(
								'Users in a selected role must set up two-factor authentication before they can use the admin. Leave all unchecked to keep enrolment optional.',
								'google-security-for-wordpress'
							) }
						</p>
						<div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
							{ Object.keys( roleList ).map( ( slug ) => (
								// eslint-disable-next-line jsx-a11y/label-has-associated-control -- the label wraps the checkbox and its text, but the rule cannot resolve the dynamic role name.
								<label
									key={ slug }
									className="flex items-center gap-x-2 text-sm text-gray-700"
								>
									<input
										type="checkbox"
										checked={ enforcedRoles.includes(
											slug
										) }
										onChange={ () => toggleRole( slug ) }
										className="h-4 w-4 rounded border-gray-300 text-indigo-600 focus:ring-indigo-600"
									/>
									{ roleList[ slug ] }
								</label>
							) ) }
						</div>
						{ /* Enrolment grace period */ }
						<div className="mt-5 flex flex-col gap-y-2 sm:flex-row sm:items-center sm:justify-between sm:gap-x-8">
							<div className="flex-1">
								<h4 className="text-sm font-medium text-gray-900">
									{ __(
										'Grace period',
										'google-security-for-wordpress'
									) }
								</h4>
								<p className="mt-1 text-sm text-gray-500">
									{ __(
										'Days a user in an enforced role can keep using the dashboard before it locks to their profile until 2FA is set up. They see a countdown notice in the meantime. Set 0 to enforce immediately.',
										'google-security-for-wordpress'
									) }
								</p>
							</div>
							<div className="flex items-center gap-x-2">
								<input
									type="number"
									min="0"
									max="30"
									step="1"
									value={ graceDays }
									onChange={ ( e ) =>
										onChange(
											'tfa_grace_days',
											e.target.value
										)
									}
									className="block w-20 rounded-md border-0 py-1.5 text-center text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 focus:ring-2 focus:ring-inset focus:ring-indigo-600 sm:text-sm"
								/>
								<span className="text-sm text-gray-600">
									{ __(
										'days',
										'google-security-for-wordpress'
									) }
								</span>
							</div>
						</div>

						{ /* Block application passwords for enforced roles */ }
						<div className="mt-6 flex items-start justify-between gap-x-6 border-t border-gray-100 pt-6">
							<div className="flex-1">
								<h4 className="text-sm font-medium text-gray-900">
									{ __(
										'Block application passwords for enforced roles',
										'google-security-for-wordpress'
									) }
								</h4>
								<p className="mt-1 text-sm text-gray-500">
									{ __(
										'Off by default: until you enable this, application-password logins (REST API / XML-RPC) for users in enforced roles authenticate with the password alone and skip the second factor. When enabled, those users can no longer create or sign in with application passwords, so a password alone can never bypass the second factor. Existing application passwords for these users stop working immediately — reconnect any site-management or backup tools with a non-enforced account (or add an exemption below) before enabling, or turn this off to restore them.',
										'google-security-for-wordpress'
									) }
								</p>
							</div>
							<div className="flex items-center gap-x-3 pt-0.5">
								<span className="text-sm text-gray-600">
									{ blockAppPasswords
										? __(
												'Enabled',
												'google-security-for-wordpress'
										  )
										: __(
												'Disabled',
												'google-security-for-wordpress'
										  ) }
								</span>
								<button
									type="button"
									aria-pressed={ blockAppPasswords }
									className={ `relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-indigo-600 focus:ring-offset-2 ${
										blockAppPasswords
											? 'bg-indigo-600'
											: 'bg-gray-200'
									}` }
									onClick={ () =>
										onChange(
											'tfa_block_app_passwords',
											blockAppPasswords ? '0' : '1'
										)
									}
								>
									<span
										aria-hidden="true"
										className={ `pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
											blockAppPasswords
												? 'translate-x-5'
												: 'translate-x-0'
										}` }
									/>
								</button>
							</div>
						</div>

						{ /* Exempt accounts (shown only when the block is on) */ }
						{ blockAppPasswords && (
							<div className="mt-4 animate-fadeIn">
								<label
									htmlFor="gswp-app-pw-exempt"
									className="block text-sm font-medium text-gray-900"
								>
									{ __(
										'Exempt accounts',
										'google-security-for-wordpress'
									) }
								</label>
								<input
									type="text"
									id="gswp-app-pw-exempt"
									value={ exemptUsers }
									onChange={ ( e ) =>
										onChange(
											'tfa_app_password_exempt_users',
											e.target.value
										)
									}
									placeholder="mcp-service, backup-bot"
									className="mt-2 block w-full rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 focus:ring-2 focus:ring-inset focus:ring-indigo-600 sm:text-sm"
								/>
								<p className="mt-2 text-sm text-gray-500">
									{ __(
										'Application passwords keep working for these usernames — use for integrations that must connect via the REST API (e.g. MCP servers). Separate multiple usernames with commas. These accounts still get the two-factor challenge on interactive logins. Prefer a dedicated service account over your own login.',
										'google-security-for-wordpress'
									) }
								</p>
							</div>
						) }

						<p className="mt-3 text-xs leading-5 text-gray-500">
							<strong>
								{ __(
									'Tip:',
									'google-security-for-wordpress'
								) }
							</strong>{ ' ' }
							{ __(
								'Enroll your own administrator account first so you do not lock yourself out when enforcing the Administrator role.',
								'google-security-for-wordpress'
							) }
						</p>
					</div>
				) }

				{ /* Trusted-browser "remember me" */ }
				{ isEnabled && (
					<div className="mt-6 flex items-start justify-between gap-x-6 border-t border-gray-100 pt-6 animate-fadeIn">
						<div className="flex-1">
							<h3 className="text-sm font-semibold text-gray-900">
								{ __(
									'Allow “Remember this browser”',
									'google-security-for-wordpress'
								) }
							</h3>
							<p className="mt-1 text-sm text-gray-500">
								{ __(
									'Adds a “Remember this browser for 30 days” checkbox to the code prompt. A trusted browser then skips the code for 30 days — but a login flagged as suspicious by Account Defender still requires it. Users can forget remembered browsers from their profile, and a password reset clears them.',
									'google-security-for-wordpress'
								) }
							</p>
						</div>
						<div className="flex items-center gap-x-3 pt-0.5">
							<span className="text-sm text-gray-600">
								{ rememberEnabled
									? __(
											'Enabled',
											'google-security-for-wordpress'
									  )
									: __(
											'Disabled',
											'google-security-for-wordpress'
									  ) }
							</span>
							<button
								type="button"
								aria-pressed={ rememberEnabled }
								className={ `relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-indigo-600 focus:ring-offset-2 ${
									rememberEnabled
										? 'bg-indigo-600'
										: 'bg-gray-200'
								}` }
								onClick={ () =>
									onChange(
										'tfa_remember',
										rememberEnabled ? '0' : '1'
									)
								}
							>
								<span
									aria-hidden="true"
									className={ `pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
										rememberEnabled
											? 'translate-x-5'
											: 'translate-x-0'
									}` }
								/>
							</button>
						</div>
					</div>
				) }

				{ /* Site-clone protection */ }
				{ isEnabled && (
					<div className="mt-6 flex items-start justify-between gap-x-6 border-t border-gray-100 pt-6 animate-fadeIn">
						<div className="flex-1">
							<h3 className="text-sm font-semibold text-gray-900">
								{ __(
									'Disable 2FA on cloned or moved sites',
									'google-security-for-wordpress'
								) }
							</h3>
							<p className="mt-1 text-sm text-gray-500">
								{ __(
									'A copied database (e.g. a staging clone) carries every enrolled user’s authenticator secret with it, so the same code would otherwise work on both sites. When enabled, a secret enrolled on a different site no longer counts as active here — the user signs in with their password and is prompted to re-enroll, so each site gets its own secret. Turning this off restores the old behavior of a secret working anywhere the database is copied.',
									'google-security-for-wordpress'
								) }
							</p>
						</div>
						<div className="flex items-center gap-x-3 pt-0.5">
							<span className="text-sm text-gray-600">
								{ envBindingEnabled
									? __(
											'Enabled',
											'google-security-for-wordpress'
									  )
									: __(
											'Disabled',
											'google-security-for-wordpress'
									  ) }
							</span>
							<button
								type="button"
								aria-pressed={ envBindingEnabled }
								className={ `relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-indigo-600 focus:ring-offset-2 ${
									envBindingEnabled
										? 'bg-indigo-600'
										: 'bg-gray-200'
								}` }
								onClick={ () =>
									onChange(
										'tfa_env_binding',
										envBindingEnabled ? '0' : '1'
									)
								}
							>
								<span
									aria-hidden="true"
									className={ `pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
										envBindingEnabled
											? 'translate-x-5'
											: 'translate-x-0'
									}` }
								/>
							</button>
						</div>
					</div>
				) }

				{ /* Non-production bypass */ }
				{ isEnabled && (
					<div className="mt-6 border-t border-gray-100 pt-6 animate-fadeIn">
						<div className="flex items-start justify-between gap-x-6">
							<div className="flex-1">
								<h3 className="text-sm font-semibold text-gray-900">
									{ __(
										'Non-production 2FA bypass',
										'google-security-for-wordpress'
									) }
								</h3>
								<p className="mt-1 text-sm text-gray-500">
									{ __(
										'Staging and local boxes cloned from production should not enforce the production second factor. When this host is declared non-production — core’s WP_ENVIRONMENT_TYPE set to staging, development, or local in wp-config, or its hostname matching a pattern below — the code challenge, the forced-enrolment redirect, and the application-password block are all skipped on it. Enrolments stay untouched, these settings travel inside cloned databases so every fresh clone self-disables by hostname, and production keeps enforcing unless its own host is listed. The password check and every bot-protection layer still apply on bypassed hosts.',
										'google-security-for-wordpress'
									) }
								</p>
							</div>
							<div className="flex items-center gap-x-3 pt-0.5">
								<span className="text-sm text-gray-600">
									{ bypassEnvEnabled
										? __(
												'Enabled',
												'google-security-for-wordpress'
										  )
										: __(
												'Disabled',
												'google-security-for-wordpress'
										  ) }
								</span>
								<button
									type="button"
									aria-pressed={ bypassEnvEnabled }
									className={ `relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-indigo-600 focus:ring-offset-2 ${
										bypassEnvEnabled
											? 'bg-indigo-600'
											: 'bg-gray-200'
									}` }
									onClick={ () =>
										onChange(
											'tfa_bypass_nonprod_env',
											bypassEnvEnabled ? '0' : '1'
										)
									}
								>
									<span
										aria-hidden="true"
										className={ `pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
											bypassEnvEnabled
												? 'translate-x-5'
												: 'translate-x-0'
										}` }
									/>
								</button>
							</div>
						</div>

						<div className="mt-4">
							<label
								htmlFor="gswp-2fa-bypass-hosts"
								className="block text-sm font-medium text-gray-900"
							>
								{ __(
									'Non-production host patterns',
									'google-security-for-wordpress'
								) }
							</label>
							<input
								type="text"
								id="gswp-2fa-bypass-hosts"
								value={ bypassHosts }
								onChange={ ( e ) =>
									onChange(
										'tfa_bypass_hosts',
										e.target.value
									)
								}
								placeholder="staging.example.com, *.staging.example.com"
								className="mt-2 block w-full rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 focus:ring-2 focus:ring-inset focus:ring-indigo-600 sm:text-sm"
							/>
							<p className="mt-2 text-sm text-gray-500">
								{ __(
									'Comma-separated; * wildcards allowed; www. is ignored and a bare * is refused. Patterns are matched against the same host identity 2FA secrets are bound to (from the site URL). List only throwaway hosts: a host that matches here has NO second factor.',
									'google-security-for-wordpress'
								) }
							</p>
							{ bypassHosts !== '' && (
								// eslint-disable-next-line jsx-a11y/label-has-associated-control -- the label wraps the checkbox and its text, but the rule cannot resolve the wrapped input.
								<label className="mt-3 flex items-center gap-x-2 text-sm text-gray-700">
									<input
										type="checkbox"
										checked={ confirmOwnHost }
										onChange={ ( e ) =>
											onChange(
												'tfa_bypass_confirm_own_host',
												e.target.checked ? '1' : '0'
											)
										}
										className="h-4 w-4 rounded border-gray-300 text-indigo-600 focus:ring-indigo-600"
									/>
									{ sprintf(
										/* translators: %s: current host name. */
										__(
											'Allow patterns that match this host (currently “%s”); without this, matching patterns are dropped at save time. Applies to this save only.',
											'google-security-for-wordpress'
										),
										siteOrigin
									) }
								</label>
							) }
						</div>

						{ bypassActive && (
							<div className="mt-4 rounded-md bg-amber-50 border border-amber-200 p-4 text-sm leading-6 text-amber-800">
								<strong>
									{ __(
										'Bypass ACTIVE on this host.',
										'google-security-for-wordpress'
									) }
								</strong>{ ' ' }
								{ sprintf(
									/* translators: %s: current host name. */
									__(
										'Second factor is being skipped here right now (host “%s”). Enrolled users sign in with their password alone until this host stops matching. If this is production, turn the bypass off immediately.',
										'google-security-for-wordpress'
									),
									siteOrigin
								) }
							</div>
						) }
					</div>
				) }

				{ /* Per-user enrolment link */ }
				<div className="mt-6 rounded-lg bg-blue-50 border border-blue-100 p-6">
					<div className="flex items-start gap-x-3">
						<svg
							className="mt-0.5 h-5 w-5 flex-none text-blue-600"
							fill="none"
							viewBox="0 0 24 24"
							stroke="currentColor"
						>
							<path
								strokeLinecap="round"
								strokeLinejoin="round"
								strokeWidth={ 1.5 }
								d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z"
							/>
						</svg>
						<div className="flex-1">
							<h3 className="text-sm font-semibold text-gray-900">
								{ __(
									'Set up 2FA from your user profile',
									'google-security-for-wordpress'
								) }
							</h3>
							<p className="mt-1 text-sm leading-6 text-gray-600">
								{ __(
									'To enroll a device, open your profile, scan the QR code with an authenticator app, and confirm the code. Each user manages their own two-factor settings there.',
									'google-security-for-wordpress'
								) }
							</p>
							<a
								href={ href }
								className="gswp-2fa-btn mt-4 inline-flex items-center gap-x-2 rounded-md bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-indigo-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 transition no-underline"
							>
								{ __(
									'Set up Two-Factor Authentication',
									'google-security-for-wordpress'
								) }
								<svg
									className="h-4 w-4"
									fill="none"
									viewBox="0 0 24 24"
									stroke="currentColor"
								>
									<path
										strokeLinecap="round"
										strokeLinejoin="round"
										strokeWidth={ 1.5 }
										d="M13.5 6H5.25A2.25 2.25 0 003 8.25v10.5A2.25 2.25 0 005.25 21h10.5A2.25 2.25 0 0018 18.75V10.5m-10.5 6L21 3m0 0h-5.25M21 3v5.25"
									/>
								</svg>
							</a>
						</div>
					</div>
				</div>
			</div>
		</div>
	);
}
