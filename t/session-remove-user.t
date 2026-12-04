use strict;
use warnings;
use Test::More;
use English qw(-no_match_vars);
use Digest::SHA qw(sha256_hex);
use BLM::Startup::SQLSession;
use Bedrock::Password;
use BLM::Startup::SQLiteSession;

{
  package Local::RemoveUser;
  use parent -norequire, 'BLM::Startup::SQLSession';
  sub do_select {
    my ( $self, $name, %args ) = @_;
    $self->{select} = [ $name, \%args ];
    return $self->{row};
  }
  sub do_sql {
    my ( $self, $name, %args ) = @_;
    push @{ $self->{calls} }, [ $name, \%args ];
    return $self->{rows};
  }
}

subtest 'legacy removal' => sub {
  my $hash = sha256_hex('secret');
  my $obj = bless { row => [ 'fred', undef, undef, undef, undef, undef, $hash ], rows => 1, calls => [] }, 'Local::RemoveUser';
  is( $obj->REMOVE_USER(username => 'fred', password => 'wrong'), 0, 'wrong password rejected' );
  is_deeply( $obj->{calls}, [], 'no SQL mutation' );
  is( $obj->REMOVE_USER(username => 'fred', password => 'secret'), 1, 'legacy account removed' );
  is_deeply( $obj->{select}, ['LOGIN', { username => 'fred' }], 'lookup receives only username' );
  is_deeply( $obj->{calls}, [['REMOVE_USER', { username => 'fred', password => $hash }]], 'only verified hash sent; no upgrade' );
  $obj->{rows} = '0E0';
  is( 0 + $obj->REMOVE_USER(username => 'fred', password => 'secret'), 0, 'concurrent credential change prevents deletion' );
  delete $obj->{row};
  eval { $obj->REMOVE_USER(username => 'fred', password => 'secret'); };
  like( $EVAL_ERROR, qr/username does not exist/, 'missing account rejected' );
};

subtest 'modern removal' => sub {
  eval { require Crypt::Argon2; Crypt::Argon2->VERSION('0.031'); };
  plan skip_all => 'Crypt::Argon2 >= 0.031 required' if $EVAL_ERROR;
  my $hash = Bedrock::Password->hash_password('secret');
  my $obj = bless { row => [ 'fred', undef, undef, undef, undef, undef, $hash ], rows => 1, calls => [] }, 'Local::RemoveUser';
  is( $obj->REMOVE_USER(username => 'fred', password => 'wrong'), 0, 'wrong password rejected' );
  is_deeply( $obj->{calls}, [], 'no SQL mutation' );
  is( $obj->REMOVE_USER(username => 'fred', password => 'secret'), 1, 'modern account removed' );
  is_deeply( $obj->{calls}, [['REMOVE_USER', { username => 'fred', password => $hash }]], 'verified hash sent unchanged' );
};

foreach my $class (qw(BLM::Startup::SQLiteSession)) {
  my $spec = $class->sql_statements->{REMOVE_USER};
  is_deeply( $spec->{args}, [qw(username password)], "$class bind contract" );
  unlike( $spec->{sql}, qr/\b(?:crypt|encrypt|sha2)\s*\(/i, "$class no SQL hashing" );
  is( $class->can('REMOVE_USER'), BLM::Startup::SQLSession->can('REMOVE_USER'), "$class shared method" );
}

done_testing;
1;
