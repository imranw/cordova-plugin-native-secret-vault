/* Illustrative AngularJS integration. Register against the actual application module.
 * This file does not modify application database services, the database or any migration state. */
(function () {
    'use strict';
    // Replace this with your actual root module, or include this module as a dependency.
    angular.module('app.database.keys', [])
        .factory('databaseKeys', ['$q', '$ionicPlatform', function ($q, $ionicPlatform) {
            var aliases = {
                main: 'app.main.db.key.v1',
                sync: 'app.sync.db.key.v1'
            };
            function aliasFor(which) {
                if (which !== 'main' && which !== 'sync') throw new Error('INVALID_DATABASE');
                return aliases[which];
            }
            function invoke(action, which) {
                var deferred = $q.defer();
                $ionicPlatform.ready(function () {
                    try {
                        var vault = window.cordova && window.cordova.plugins &&
                            window.cordova.plugins.nativeSecretVault;
                        if (!vault) throw new Error('SECURE_STORAGE_UNAVAILABLE');
                        $q.when(vault[action](aliasFor(which))).then(deferred.resolve, deferred.reject);
                    } catch (e) { deferred.reject(e); }
                });
                return deferred.promise;
            }
            return {
                get: function (which) { return invoke('get', which); },
                // Call only from a separately verified provisioning or migration state machine.
                // Do NOT call in the catch handler of get(), or simply because exists() is false.
                generateForConfirmedProvisioning: function (which) { return invoke('generate', which); }
            };
        }]);
}());

/* Normal opening example inside the database opening function, AFTER successful migration:
   Inject databaseKeys. Keep your existing options, wrapper, validated retry handling,
   and schema creation. The sync service uses 'sync' and its own connection variable.

   return databaseKeys.get('main').then(function (key) {
       options.key = key;
       return openDatabase.open(options, 1);
   }).then(function (db) {
       appState.db = db;
       return 'OK';
   });

   This is not a drop-in replacement for the entire openDB function. Verify that the
   Angular openDatabase wrapper actually checks database readability with the expected
   key and does not auto-delete, recreate or fall back to an unencrypted database.
   Do not log options or key. Migration and fresh installation handling are separate.
*/
